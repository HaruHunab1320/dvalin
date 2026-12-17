//! End-to-end integration tests for `dvalin-worker` coordinator dispatch, CAS sync, trust-tier
//! `ActionCache` isolation, `--queue-dir`, `--once --json`, and startup secret stripping (`M6-C1`).

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use dvalin_cas::{DEFAULT_CHUNK_SIZE, LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, CanonicalPath, CasStore, FileMode, LeafEntry, LeafKind, ObjectId, RefName, RepoId,
    TreeId, build_merkle_tree,
};
use dvalin_forge::action_cache::ActionCache;
use dvalin_forge::dispatcher::{
    CoordinatorClient, CoordinatorClientConfig, DEFAULT_OPERATOR_ENV_CEILING, DispatchSource,
    LocalFileQueue, WorkerDispatcher, WorkerDispatcherConfig,
};
use dvalin_forge::sandbox::SandboxConfig;
use dvalin_forge::worker::{WarmWorkerPool, WorkerPoolConfig};
use dvalin_proto::v1::{
    CasStreamFrame, ClaimedForgeJob, ForgeJobClaimRequest, ForgeJobClaimResponse,
    ForgeJobCompleteRequest, ForgeJobHeartbeatRequest, ForgeJobSpec, ForgeJobStatus,
    ForgeTrustTier, GetBatchRequest, HasManyRequest, HasManyResponse, ObjectEncoding,
    PutBatchResponse,
};
use dvalin_workspace::{LocalWorkspaceConfig, LocalWorkspaceProvider};
use tempfile::TempDir;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn Error>>;

#[derive(Clone)]
struct MockCoordinatorState {
    cas: Arc<LocalNvmeCas>,
    expected_token: String,
    queued_jobs: Arc<Mutex<Vec<ClaimedForgeJob>>>,
    heartbeats: Arc<Mutex<Vec<(String, ForgeJobHeartbeatRequest)>>>,
    completions: Arc<Mutex<Vec<(String, ForgeJobCompleteRequest)>>>,
}

fn check_bearer_auth(headers: &HeaderMap, expected: &str) -> bool {
    let want = format!("Bearer {expected}");
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(want.as_str())
}

async fn mock_claim_handler(
    State(state): State<MockCoordinatorState>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<ForgeJobClaimRequest>,
) -> impl IntoResponse {
    if !check_bearer_auth(&headers, &state.expected_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let mut queue = match state.queued_jobs.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let take = req.max_jobs.min(queue.len());
    let jobs: Vec<ClaimedForgeJob> = queue.drain(..take).collect();
    (StatusCode::OK, axum::Json(ForgeJobClaimResponse { jobs })).into_response()
}

async fn mock_heartbeat_handler(
    State(state): State<MockCoordinatorState>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
    axum::Json(req): axum::Json<ForgeJobHeartbeatRequest>,
) -> impl IntoResponse {
    if !check_bearer_auth(&headers, &state.expected_token) {
        return StatusCode::UNAUTHORIZED;
    }
    let mut hb = match state.heartbeats.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    hb.push((job_id, req));
    StatusCode::OK
}

async fn mock_complete_handler(
    State(state): State<MockCoordinatorState>,
    headers: HeaderMap,
    AxumPath(job_id): AxumPath<String>,
    axum::Json(req): axum::Json<ForgeJobCompleteRequest>,
) -> impl IntoResponse {
    if !check_bearer_auth(&headers, &state.expected_token) {
        return StatusCode::UNAUTHORIZED;
    }
    let mut comp = match state.completions.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    comp.push((job_id, req));
    StatusCode::OK
}

async fn mock_has_many_handler(
    State(state): State<MockCoordinatorState>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<HasManyRequest>,
) -> impl IntoResponse {
    if !check_bearer_auth(&headers, &state.expected_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let flags = match state.cas.has_many(&req.ids).await {
        Ok(f) => f,
        Err(err) => return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    };
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for (id, is_present) in req.ids.into_iter().zip(flags) {
        if is_present {
            present.push(id);
        } else {
            missing.push(id);
        }
    }
    (
        StatusCode::OK,
        axum::Json(HasManyResponse { present, missing }),
    )
        .into_response()
}

async fn mock_get_batch_handler(
    State(state): State<MockCoordinatorState>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<GetBatchRequest>,
) -> impl IntoResponse {
    if !check_bearer_auth(&headers, &state.expected_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let mut frames = Vec::new();
    let mut seen = BTreeSet::new();
    let mut count = 0u64;
    for id in req.ids {
        if !seen.insert(id) {
            continue;
        }
        let payload = match id {
            ObjectId::Blob(b) => match state.cas.get_blob(&b).await {
                Ok(data) => data,
                Err(err) => return (StatusCode::NOT_FOUND, err.to_string()).into_response(),
            },
            ObjectId::Tree(t) => match state.cas.get_tree(&t).await {
                Ok(tree) => match tree.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
                            .into_response();
                    }
                },
                Err(err) => return (StatusCode::NOT_FOUND, err.to_string()).into_response(),
            },
        };
        let uncompressed_size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        frames.push(CasStreamFrame::Header {
            id,
            uncompressed_size,
            encoding: ObjectEncoding::Raw,
        });
        for (idx, chunk) in payload.chunks(DEFAULT_CHUNK_SIZE).enumerate() {
            let chunk_index = u32::try_from(idx).unwrap_or(u32::MAX);
            frames.push(CasStreamFrame::Chunk {
                id,
                chunk_index,
                data: chunk.to_vec(),
            });
        }
        frames.push(CasStreamFrame::EndOfObject { id });
        count = count.saturating_add(1);
    }
    frames.push(CasStreamFrame::Done {
        object_count: count,
    });
    (StatusCode::OK, axum::Json(frames)).into_response()
}

async fn mock_put_batch_handler(
    State(state): State<MockCoordinatorState>,
    headers: HeaderMap,
    axum::Json(frames): axum::Json<Vec<CasStreamFrame>>,
) -> impl IntoResponse {
    if !check_bearer_auth(&headers, &state.expected_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let mut stored = Vec::new();
    let mut deduplicated = Vec::new();
    let mut bytes_received = 0u64;
    let mut current: Option<(ObjectId, Vec<u8>)> = None;

    for frame in frames {
        match frame {
            CasStreamFrame::Header { id, encoding, .. } => {
                if encoding != ObjectEncoding::Raw {
                    return (StatusCode::BAD_REQUEST, "only raw encoding supported")
                        .into_response();
                }
                current = Some((id, Vec::new()));
            }
            CasStreamFrame::Chunk { data, .. } => {
                if let Some((_, ref mut buf)) = current {
                    bytes_received =
                        bytes_received.saturating_add(u64::try_from(data.len()).unwrap_or(0));
                    buf.extend_from_slice(&data);
                }
            }
            CasStreamFrame::EndOfObject { id } => {
                if let Some((_, buf)) = current.take() {
                    let existed = state.cas.has_object(&id).await.unwrap_or(false);
                    if let ObjectId::Blob(_) = id
                        && let Err(err) = state.cas.put_blob(&buf).await
                    {
                        return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
                    }
                    if existed {
                        deduplicated.push(id);
                    } else {
                        stored.push(id);
                    }
                }
            }
            CasStreamFrame::Done { .. } => {}
        }
    }

    (
        StatusCode::OK,
        axum::Json(PutBatchResponse {
            stored,
            deduplicated,
            bytes_received,
        }),
    )
        .into_response()
}

async fn spawn_mock_coordinator(
    server_cas: Arc<LocalNvmeCas>,
    token: &str,
    jobs: Vec<ClaimedForgeJob>,
) -> Result<(String, MockCoordinatorState, tokio::task::JoinHandle<()>), Box<dyn Error>> {
    let state = MockCoordinatorState {
        cas: server_cas,
        expected_token: token.to_owned(),
        queued_jobs: Arc::new(Mutex::new(jobs)),
        heartbeats: Arc::new(Mutex::new(Vec::new())),
        completions: Arc::new(Mutex::new(Vec::new())),
    };
    let router = Router::new()
        .route("/v1/forge/jobs/claim", post(mock_claim_handler))
        .route(
            "/v1/forge/jobs/{job_id}/heartbeat",
            post(mock_heartbeat_handler),
        )
        .route(
            "/v1/forge/jobs/{job_id}/complete",
            post(mock_complete_handler),
        )
        .route("/v1/cas/has-many", post(mock_has_many_handler))
        .route("/v1/cas/get-batch", post(mock_get_batch_handler))
        .route("/v1/cas/put-batch", post(mock_put_batch_handler))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((format!("http://{addr}"), state, srv_handle))
}

fn make_claimed_job(
    job_id: &str,
    lease_id: &str,
    repo: &RepoId,
    target_ref: &RefName,
    head_tree: TreeId,
    trust_tier: ForgeTrustTier,
    actor: &ActorId,
) -> ClaimedForgeJob {
    ClaimedForgeJob {
        job_id: job_id.to_owned(),
        lease_id: lease_id.to_owned(),
        lease_expires_at_ms: 9_999_999_999_999,
        spec: ForgeJobSpec {
            repo: repo.clone(),
            target_ref: target_ref.clone(),
            base_tree: None,
            head_tree,
            trust_tier,
            requested_by: actor.clone(),
            targets: Vec::new(),
        },
    }
}

async fn seed_tree_with_manifest(
    cas: &dyn CasStore,
    manifest_toml: &str,
) -> Result<TreeId, Box<dyn Error>> {
    let files: &[(&str, &[u8], FileMode)] = &[
        ("dvalin.toml", manifest_toml.as_bytes(), FileMode::Regular),
        (
            "src/lib.rs",
            b"pub fn answer() -> i32 { 42 }\n",
            FileMode::Regular,
        ),
    ];
    let mut leaves = Vec::with_capacity(files.len());
    for &(rel, bytes, mode) in files {
        let blob_id = cas.put_blob(bytes).await?;
        let size = u64::try_from(bytes.len())?;
        leaves.push(LeafEntry::new(
            CanonicalPath::parse(rel)?,
            mode,
            LeafKind::Blob { id: blob_id, size },
        )?);
    }
    let snap = build_merkle_tree(leaves)?;
    for tree in snap.trees.values() {
        let _ = cas.put_tree(tree).await?;
    }
    Ok(snap.root)
}

fn build_test_dispatcher(
    base_url: &str,
    token: &str,
    worker_cas: &Arc<LocalNvmeCas>,
    cache_dir: &Path,
    ws_dir: &Path,
) -> Result<(WarmWorkerPool, WorkerDispatcher), Box<dyn Error>> {
    let action_cache = ActionCache::new(cache_dir, Arc::clone(worker_cas) as Arc<dyn CasStore>)?;
    let ws_provider = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        cache_dir, ws_dir,
    )));
    let ceiling: Vec<String> = DEFAULT_OPERATOR_ENV_CEILING
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let sandbox =
        SandboxConfig::new(Duration::from_secs(10)).with_env_ceiling_allowlist(Some(ceiling));
    let pool = WarmWorkerPool::new(
        WorkerPoolConfig::new(1).with_default_sandbox(sandbox),
        Arc::clone(worker_cas) as Arc<dyn CasStore>,
        ws_provider,
    )?;

    let client = CoordinatorClient::new(
        CoordinatorClientConfig::new(base_url).with_token(Some(token.to_owned())),
    )?;
    let dispatcher = WorkerDispatcher::new(
        WorkerDispatcherConfig::new("worker-test-1")
            .with_lease_secs(20)
            .with_heartbeat_interval(Duration::from_millis(50)),
        DispatchSource::Coordinator(client),
        Arc::clone(worker_cas) as Arc<dyn CasStore>,
        action_cache,
        pool.clone(),
    )?;
    Ok((pool, dispatcher))
}

#[tokio::test]
async fn coordinator_dispatch_syncs_cas_isolates_trust_tiers_heartbeats_and_completes() -> TestResult
{
    let tmp = TempDir::new()?;
    let server_cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("server-cas"),
    ))?);
    let worker_cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("worker-cas"),
    ))?);
    let cache_dir = tmp.path().join("worker-cache");
    let ws_dir = tmp.path().join("worker-ws");

    let manifest = r#"
[targets.build_artifact]
tier = "fast"
sources = ["src/**/*.rs"]
outputs = ["dist/out.txt"]
env_allowlist = ["PATH", "HOME", "AWS_SECRET_ACCESS_KEY"]
command = [
  "/bin/sh",
  "-c",
  "/bin/mkdir -p dist && /bin/sleep 0.16 && printf 'artifact-v1' > dist/out.txt && echo coord-stdout-ok"
]
"#;
    let head_tree = seed_tree_with_manifest(server_cas.as_ref(), manifest).await?;
    let repo = RepoId::parse("dvalin-coord-e2e")?;
    let target_ref = RefName::parse("refs/heads/main")?;
    let actor = ActorId::parse("agent:ci-bot")?;
    let token_hex = "0123456789abcdef0123456789abcdef";

    let jobs = vec![
        make_claimed_job(
            "job-pr-1",
            "lease-pr-1",
            &repo,
            &target_ref,
            head_tree,
            ForgeTrustTier::Pr,
            &actor,
        ),
        make_claimed_job(
            "job-main-2",
            "lease-main-2",
            &repo,
            &target_ref,
            head_tree,
            ForgeTrustTier::Main,
            &actor,
        ),
        make_claimed_job(
            "job-pr-3",
            "lease-pr-3",
            &repo,
            &target_ref,
            head_tree,
            ForgeTrustTier::Pr,
            &actor,
        ),
    ];
    let (base_url, state, srv_handle) =
        spawn_mock_coordinator(Arc::clone(&server_cas), token_hex, jobs).await?;
    let (pool, dispatcher) =
        build_test_dispatcher(&base_url, token_hex, &worker_cas, &cache_dir, &ws_dir)?;

    let rep_1 = dispatcher.run_once(1).await?;
    assert_eq!(rep_1[0].job_id, "job-pr-1");
    assert_eq!(rep_1[0].status, ForgeJobStatus::Passed);
    assert!(rep_1[0].cas_objects_synced >= 4);
    assert!(rep_1[0].stdio_blobs_uploaded >= 1);
    assert!(!rep_1[0].outcomes[0].cache_hit);

    let main_dir = cache_dir.join("actions/main");
    assert!(
        !main_dir.exists()
            || walkdir::WalkDir::new(&main_dir)
                .into_iter()
                .filter_map(Result::ok)
                .all(|e| !e.file_type().is_file()),
        "PR run must not populate actions/main/"
    );

    let rep_2 = dispatcher.run_once(1).await?;
    assert_eq!(rep_2[0].job_id, "job-main-2");
    assert!(!rep_2[0].outcomes[0].cache_hit);

    let rep_3 = dispatcher.run_once(1).await?;
    assert_eq!(rep_3[0].job_id, "job-pr-3");
    assert!(rep_3[0].outcomes[0].cache_hit);

    srv_handle.abort();
    pool.shutdown().await?;

    let hb_count = state.heartbeats.lock().map_err(|e| e.to_string())?.len();
    assert!(
        hb_count >= 2,
        "expected periodic heartbeats, saw {hb_count}"
    );

    let completions = state.completions.lock().map_err(|e| e.to_string())?.clone();
    assert_eq!(completions.len(), 3);
    assert_eq!(
        server_cas
            .get_blob(&completions[0].1.outcomes[0].stdout_blob)
            .await?,
        b"coord-stdout-ok\n"
    );
    Ok(())
}

fn run_worker_cli(
    base_dir: &Path,
    tag: &str,
    extra_args: &[&str],
    envs: &[(&str, &str)],
) -> Result<std::process::Output, Box<dyn Error>> {
    let worker_bin = env!("CARGO_BIN_EXE_dvalin-worker");
    let mut cmd = StdCommand::new(worker_bin);
    cmd.args([
        "--cas-dir",
        &base_dir.join(format!("{tag}-cas")).display().to_string(),
        "--cache-dir",
        &base_dir.join(format!("{tag}-cache")).display().to_string(),
        "--workspaces-dir",
        &base_dir.join(format!("{tag}-ws")).display().to_string(),
        "--once",
        "--json",
    ])
    .args(extra_args);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

#[tokio::test]
async fn dvalin_worker_cli_once_json_readiness_and_queue_dir_strip_secrets() -> TestResult {
    let tmp = TempDir::new()?;

    let readiness_out = run_worker_cli(tmp.path(), "ready", &[], &[])?;
    assert!(readiness_out.status.success());
    let ready_json: serde_json::Value = serde_json::from_slice(&readiness_out.stdout)?;
    assert_eq!(
        ready_json
            .get("targets_loaded")
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );
    assert!(ready_json.get("reports").is_none());

    let q_cas_dir = tmp.path().join("q-cas");
    let queue_dir = tmp.path().join("queue");
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(&q_cas_dir))?);
    let manifest = r#"
[targets.env_audit]
tier = "fast"
sources = ["src/**/*.rs"]
env_allowlist = [
  "PATH", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "GH_TOKEN",
  "DVALIN_TOKEN", "MY_APP_SECRET", "DB_PASSWORD", "SSH_PRIVATE_KEY", "SERVICE_API_KEY"
]
command = ["/usr/bin/env"]
"#;
    let head_tree = seed_tree_with_manifest(cas.as_ref(), manifest).await?;
    let job_id = "local-queue-job-1";
    let _ = LocalFileQueue::open(&queue_dir)?.enqueue(&make_claimed_job(
        job_id,
        "local-lease-1",
        &RepoId::parse("dvalin-q-test")?,
        &RefName::parse("refs/heads/main")?,
        head_tree,
        ForgeTrustTier::Main,
        &ActorId::parse("agent:local")?,
    ))?;

    let q_str = queue_dir.display().to_string();
    let q_out = run_worker_cli(
        tmp.path(),
        "q",
        &[
            "--queue-dir",
            &q_str,
            "--env-ceiling",
            "PATH,HOME,AWS_SECRET_ACCESS_KEY",
            "--concurrency",
            "2",
        ],
        &[
            ("AWS_SECRET_ACCESS_KEY", "aws-secret"),
            ("GITHUB_TOKEN", "ghp-secret"),
            ("GH_TOKEN", "gho-secret"),
            ("DVALIN_TOKEN", "deadbeef"),
            ("MY_APP_SECRET", "app-secret"),
            ("DB_PASSWORD", "db-pass"),
            ("SSH_PRIVATE_KEY", "priv-key"),
            ("SERVICE_API_KEY", "api-key"),
        ],
    )?;
    assert!(
        q_out.status.success(),
        "queue-dir worker failed: {}",
        String::from_utf8_lossy(&q_out.stderr)
    );

    let q_json: serde_json::Value = serde_json::from_slice(&q_out.stdout)?;
    let ceiling_arr = q_json
        .get("env_ceiling")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing env_ceiling array")?;
    assert!(
        !ceiling_arr
            .iter()
            .any(|v| v.as_str() == Some("AWS_SECRET_ACCESS_KEY"))
    );

    let completed: ForgeJobCompleteRequest = serde_json::from_slice(&fs::read(
        queue_dir.join("completed").join(format!("{job_id}.json")),
    )?)?;
    assert_eq!(completed.status, ForgeJobStatus::Passed);
    let env_stdout = String::from_utf8(cas.get_blob(&completed.outcomes[0].stdout_blob).await?)?;
    assert!(env_stdout.contains("PATH="));
    for leaked in [
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "DVALIN_TOKEN",
        "MY_APP_SECRET",
        "DB_PASSWORD",
        "SSH_PRIVATE_KEY",
        "SERVICE_API_KEY",
    ] {
        assert!(
            !env_stdout.contains(leaked),
            "`{leaked}` leaked: {env_stdout}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dvalin_worker_cli_server_reads_token_file_and_strips_dvalin_token_env() -> TestResult {
    let tmp = TempDir::new()?;
    let server_cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        tmp.path().join("srv-cas"),
    ))?);
    let manifest = r#"
[targets.probe]
tier = "fast"
sources = ["src/**/*.rs"]
env_allowlist = ["PATH", "DVALIN_TOKEN", "AWS_SECRET_ACCESS_KEY"]
command = ["/usr/bin/env"]
"#;
    let head_tree = seed_tree_with_manifest(server_cas.as_ref(), manifest).await?;
    let repo = RepoId::parse("dvalin-srv-cli")?;
    let target_ref = RefName::parse("refs/heads/main")?;
    let actor = ActorId::parse("agent:dvalin-worker")?;
    let bearer_hex = "abcdef0123456789abcdef0123456789";

    let token_file = tmp.path().join("worker.token");
    fs::write(
        &token_file,
        format!(r#"{{"token":{{"version":1}},"bearer":"{bearer_hex}"}}"#),
    )?;

    let jobs = vec![
        make_claimed_job(
            "cli-srv-job-1",
            "cli-srv-lease-1",
            &repo,
            &target_ref,
            head_tree,
            ForgeTrustTier::Main,
            &actor,
        ),
        make_claimed_job(
            "cli-srv-job-2",
            "cli-srv-lease-2",
            &repo,
            &target_ref,
            head_tree,
            ForgeTrustTier::Main,
            &actor,
        ),
    ];
    let (url, state, srv_handle) =
        spawn_mock_coordinator(Arc::clone(&server_cas), bearer_hex, jobs).await?;

    let token_file_str = token_file.display().to_string();
    let out_file = run_worker_cli(
        tmp.path(),
        "w1",
        &[
            "--server",
            &url,
            "--token-file",
            &token_file_str,
            "--concurrency",
            "1",
        ],
        &[("AWS_SECRET_ACCESS_KEY", "strip-me")],
    )?;
    assert!(
        out_file.status.success(),
        "--token-file failed: {}",
        String::from_utf8_lossy(&out_file.stderr)
    );

    let out_env = run_worker_cli(
        tmp.path(),
        "w2",
        &["--server", &url, "--concurrency", "1"],
        &[
            ("DVALIN_TOKEN", bearer_hex),
            ("AWS_SECRET_ACCESS_KEY", "strip-me-2"),
        ],
    )?;
    srv_handle.abort();
    assert!(
        out_env.status.success(),
        "DVALIN_TOKEN failed: {}",
        String::from_utf8_lossy(&out_env.stderr)
    );

    let completions = state.completions.lock().map_err(|e| e.to_string())?.clone();
    assert_eq!(completions.len(), 2);
    for (job_id, req) in &completions {
        assert_eq!(req.status, ForgeJobStatus::Passed, "job {job_id} failed");
        let stdout = String::from_utf8(server_cas.get_blob(&req.outcomes[0].stdout_blob).await?)?;
        assert!(!stdout.contains("DVALIN_TOKEN"));
        assert!(!stdout.contains("AWS_SECRET_ACCESS_KEY"));
    }
    Ok(())
}
