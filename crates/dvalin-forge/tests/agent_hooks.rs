//! End-to-end integration tests for model-agnostic CLI and webhook agent hooks (`M4-B1`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use dvalin_core::{
    BlobId, CanonicalPath, CapabilityScope, ChangesetId, LineConflictHunk, Permission, RefName,
    RepoId,
};
use dvalin_forge::hooks::{
    ConflictFileDiff, ConflictHookPayload, ConflictHookResponse, ConflictResolutionDecision,
    FailureTriageHookPayload, FailureTriageHookResponse, FallbackDisposition, HOOK_SCHEMA_VERSION,
    HookDispatcher, HookOutcome, HookPolicy, HookTransport, PAYLOAD_FILE_ENV_VAR,
    ProposedFilePatch, TriageDisposition,
};
use dvalin_forge::sandbox::CancelController;
use tempfile::TempDir;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn Error>>;

fn sample_conflict_payload(
    working_dir: Option<&Path>,
    scope: CapabilityScope,
) -> Result<ConflictHookPayload, Box<dyn Error>> {
    let repo = RepoId::parse("dvalin-hooks-test")?;
    let target_ref = RefName::parse("refs/heads/main")?;
    let cs = ChangesetId::hash_canonical(b"conflict-changeset");
    let conflicted = CanonicalPath::parse("crates/demo/src/lib.rs")?;

    let diff = ConflictFileDiff::new(conflicted.clone())
        .with_hunks(vec![LineConflictHunk {
            base_start_line: Some(1),
            base_lines: vec!["pub fn merged() -> u32 { 0 }".to_owned()],
            ours_lines: vec!["pub fn merged() -> u32 { 20 }".to_owned()],
            theirs_lines: vec!["pub fn merged() -> u32 { 22 }".to_owned()],
        }])
        .with_conflict_markers(
            "<<<<<<< ours\npub fn merged() -> u32 { 20 }\n||||||| base\npub fn merged() -> u32 { 0 }\n=======\npub fn merged() -> u32 { 22 }\n>>>>>>> theirs\n",
        );

    let mut payload = ConflictHookPayload::new(repo, target_ref, cs, vec![conflicted], scope)
        .with_conflict_diffs(vec![diff]);
    if let Some(dir) = working_dir {
        payload = payload.with_working_dir(dir);
    }
    Ok(payload)
}

fn sample_triage_payload(
    scope: CapabilityScope,
) -> Result<FailureTriageHookPayload, Box<dyn Error>> {
    let repo = RepoId::parse("dvalin-hooks-test")?;
    let cs = ChangesetId::hash_canonical(b"triage-changeset");
    Ok(
        FailureTriageHookPayload::new(repo, cs, "//crates/demo:unit_test", Some(101), 1, scope)
            .with_excerpts("running 4 tests", "connection reset by peer")
            .with_log_blobs(
                Some(BlobId::hash_bytes(b"stdout-full")),
                Some(BlobId::hash_bytes(b"stderr-full")),
            ),
    )
}

async fn spawn_webhook_server(
    router: Router,
) -> Result<(String, tokio::task::JoinHandle<()>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((format!("http://{addr}/hook"), handle))
}

#[tokio::test]
async fn cli_conflict_hook_resolves_patch_isolates_env_and_cleans_payload_file() -> TestResult {
    let temp = TempDir::new()?;
    let repo_dir = temp.path().join("repo");
    let record_dir = temp.path().join("record");
    fs::create_dir_all(&repo_dir)?;
    fs::create_dir_all(&record_dir)?;

    let repo = RepoId::parse("dvalin-hooks-test")?;
    let conflicted = CanonicalPath::parse("crates/demo/src/lib.rs")?;
    let scope = CapabilityScope::new(
        repo,
        vec![conflicted.clone()],
        BTreeSet::from([Permission::Read, Permission::Write]),
    );
    let payload = sample_conflict_payload(Some(&repo_dir), scope)?;

    let payload_path_out = record_dir.join("payload_path.txt");
    let payload_copy_out = record_dir.join("payload_copy.json");
    let arg_out = record_dir.join("arg1.txt");
    let env_out = record_dir.join("env.txt");
    let pwd_out = record_dir.join("pwd.txt");

    let script = format!(
        "set -eu\n\
         printf '%s' \"${PAYLOAD_FILE_ENV_VAR}\" > '{}'\n\
         /bin/cat \"${PAYLOAD_FILE_ENV_VAR}\" > '{}'\n\
         printf '%s' \"$1\" > '{}'\n\
         /usr/bin/env > '{}'\n\
         pwd > '{}'\n\
         /bin/cat <<'JSON'\n\
{{\"schema_version\":1,\"decision\":{{\"kind\":\"propose_patches\",\"patches\":[{{\"path\":\"crates/demo/src/lib.rs\",\"new_content\":\"pub fn merged() -> u32 {{ 42 }}\\n\"}}],\"summary\":\"combined both branches\"}},\"metadata\":{{\"runner\":\"mock-sh\"}}}}\n\
JSON\n",
        payload_path_out.display(),
        payload_copy_out.display(),
        arg_out.display(),
        env_out.display(),
        pwd_out.display(),
    );

    let transport = HookTransport::CliSubprocess {
        program: "/bin/sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            script,
            "mock-agent-hook".to_owned(),
            "{payload_file}".to_owned(),
        ],
        env_allowlist: Vec::new(),
        extra_env: BTreeMap::from([("EXPLICIT_AGENT_VAR".to_owned(), "isolated-ok".to_owned())]),
    };
    let dispatcher = HookDispatcher::new(
        transport,
        HookPolicy::new(Duration::from_secs(5)).with_max_retries(0),
    )?;

    let outcome = dispatcher.dispatch_conflict_hook(&payload).await?;
    let HookOutcome::Resolved {
        response, attempts, ..
    } = outcome
    else {
        return Err(format!("expected Resolved outcome, got {outcome:?}").into());
    };
    assert_eq!(attempts, 1);
    assert_eq!(response.schema_version, HOOK_SCHEMA_VERSION);
    assert_eq!(
        response.metadata,
        Some(BTreeMap::from([(
            "runner".to_owned(),
            "mock-sh".to_owned()
        )]))
    );
    assert_eq!(
        response.decision,
        ConflictResolutionDecision::ProposePatches {
            patches: vec![ProposedFilePatch::new(
                conflicted,
                "pub fn merged() -> u32 { 42 }\n",
            )],
            summary: "combined both branches".to_owned(),
        }
    );

    let recorded_payload_path = fs::read_to_string(&payload_path_out)?;
    let recorded_arg1 = fs::read_to_string(&arg_out)?;
    assert_ne!(recorded_payload_path, "");
    assert_eq!(recorded_payload_path, recorded_arg1);
    assert!(
        !Path::new(&recorded_payload_path).exists(),
        "temporary payload file `{recorded_payload_path}` was not cleaned up"
    );

    let recorded_payload: ConflictHookPayload =
        serde_json::from_str(&fs::read_to_string(&payload_copy_out)?)?;
    assert_eq!(recorded_payload, payload);

    let child_env = fs::read_to_string(&env_out)?;
    assert!(child_env.contains("EXPLICIT_AGENT_VAR=isolated-ok"));
    assert!(child_env.contains(&format!("{PAYLOAD_FILE_ENV_VAR}={recorded_payload_path}")));
    assert!(!child_env.contains("HOME="));
    assert!(!child_env.contains("USER="));
    assert!(!child_env.contains("PATH="));

    let child_pwd = fs::read_to_string(&pwd_out)?;
    assert_eq!(
        fs::canonicalize(child_pwd.trim())?,
        fs::canonicalize(&repo_dir)?
    );
    Ok(())
}

#[tokio::test]
async fn cli_secret_env_child_probe() -> TestResult {
    // Runs full probe only when spawned by `cli_hook_strips_custom_host_secret_env`
    // so we test process-level host secret stripping without `unsafe set_var`.
    if std::env::var_os("DVALIN_HOOK_SECRET_PROBE").is_none() {
        return Ok(());
    }

    let temp = TempDir::new()?;
    let env_out = temp.path().join("child_env.txt");
    let repo = RepoId::parse("dvalin-hooks-test")?;
    let conflicted = CanonicalPath::parse("crates/demo/src/lib.rs")?;
    let scope = CapabilityScope::new(
        repo,
        vec![conflicted.clone()],
        BTreeSet::from([Permission::Read, Permission::Write]),
    );
    let payload = sample_conflict_payload(Some(temp.path()), scope)?;

    let script = format!(
        "/usr/bin/env > '{}'\n\
         /bin/cat <<'JSON'\n\
{{\"schema_version\":1,\"decision\":{{\"kind\":\"propose_patches\",\"patches\":[{{\"path\":\"crates/demo/src/lib.rs\",\"new_content\":\"ok\\n\"}}],\"summary\":\"ok\"}}}}\n\
JSON\n",
        env_out.display(),
    );

    let dispatcher = HookDispatcher::new(
        HookTransport::cli("/bin/sh", vec!["-c".to_owned(), script]),
        HookPolicy::new(Duration::from_secs(5)).with_max_retries(0),
    )?;
    let outcome = dispatcher.dispatch_conflict_hook(&payload).await?;
    assert!(outcome.is_resolved());

    let captured_env = fs::read_to_string(&env_out)?;
    assert!(
        !captured_env.contains("DVALIN_HOOK_TEST_SECRET"),
        "secret host env leaked into CLI hook subprocess: {captured_env}"
    );
    assert!(captured_env.contains(&format!("{PAYLOAD_FILE_ENV_VAR}=")));
    Ok(())
}

#[test]
fn cli_hook_strips_custom_host_secret_env() -> TestResult {
    let exe = std::env::current_exe()?;
    let output = StdCommand::new(exe)
        .args(["--exact", "cli_secret_env_child_probe", "--nocapture"])
        .env("DVALIN_HOOK_SECRET_PROBE", "1")
        .env("DVALIN_HOOK_TEST_SECRET", "super-secret-api-key")
        .output()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!(
            "cli_secret_env_child_probe failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            stdout,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    assert!(
        stdout.contains("cli_secret_env_child_probe ... ok") && stdout.contains("1 passed"),
        "expected child probe test to execute, got:\n{stdout}"
    );
    Ok(())
}

#[tokio::test]
async fn cli_hook_timeout_kills_subprocess_and_returns_fallback() -> TestResult {
    let temp = TempDir::new()?;
    let path_record = temp.path().join("payload_path.txt");
    let repo = RepoId::parse("dvalin-hooks-test")?;
    let conflicted = CanonicalPath::parse("crates/demo/src/lib.rs")?;
    let scope = CapabilityScope::new(
        repo,
        vec![conflicted],
        BTreeSet::from([Permission::Read, Permission::Write]),
    );
    let payload = sample_conflict_payload(Some(temp.path()), scope)?;

    let script = format!(
        "printf '%s' \"${PAYLOAD_FILE_ENV_VAR}\" > '{}'\n/bin/sleep 30\n",
        path_record.display()
    );
    let dispatcher = HookDispatcher::new(
        HookTransport::cli("/bin/sh", vec!["-c".to_owned(), script]),
        HookPolicy::new(Duration::from_millis(80)).with_max_retries(0),
    )?;

    let start = Instant::now();
    let outcome = dispatcher.dispatch_conflict_hook(&payload).await?;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "timed-out CLI hook took too long: {elapsed:?}"
    );

    let HookOutcome::Fallback {
        disposition,
        reason,
        attempts,
    } = outcome
    else {
        return Err(format!("expected Fallback on timeout, got {outcome:?}").into());
    };
    assert_eq!(disposition, FallbackDisposition::Reject);
    assert_eq!(attempts, 1);
    assert!(reason.contains("timed out"), "unexpected reason: {reason}");

    if path_record.exists() {
        let recorded = fs::read_to_string(&path_record)?;
        assert!(
            !Path::new(&recorded).exists(),
            "temp payload file `{recorded}` leaked after timeout"
        );
    }
    Ok(())
}

#[tokio::test]
async fn cli_hook_invalid_json_oversized_stdout_and_cancel_fall_back_safely() -> TestResult {
    let repo = RepoId::parse("dvalin-hooks-test")?;
    let conflicted = CanonicalPath::parse("crates/demo/src/lib.rs")?;
    let scope = CapabilityScope::new(
        repo,
        vec![conflicted],
        BTreeSet::from([Permission::Read, Permission::Write]),
    );
    let payload = sample_conflict_payload(None, scope)?;

    // Invalid JSON should not retry and should safely downgrade to Reject.
    let bad_json_dispatcher = HookDispatcher::new(
        HookTransport::cli(
            "/bin/sh",
            vec!["-c".to_owned(), "printf '{not-json'".to_owned()],
        ),
        HookPolicy::new(Duration::from_secs(5)).with_max_retries(2),
    )?;
    let bad_outcome = bad_json_dispatcher.dispatch_conflict_hook(&payload).await?;
    assert!(matches!(
        bad_outcome,
        HookOutcome::Fallback {
            disposition: FallbackDisposition::Reject,
            attempts: 1,
            ..
        }
    ));

    // Oversized stdout exceeds max_response_bytes cleanly.
    let oversized_dispatcher = HookDispatcher::new(
        HookTransport::cli(
            "/bin/sh",
            vec![
                "-c".to_owned(),
                "printf '0123456789012345678901234567890123456789012345678901234567890123456789'"
                    .to_owned(),
            ],
        ),
        HookPolicy::new(Duration::from_secs(5))
            .with_max_retries(1)
            .with_max_response_bytes(32),
    )?;
    let oversized_outcome = oversized_dispatcher
        .dispatch_conflict_hook(&payload)
        .await?;
    let HookOutcome::Fallback {
        disposition,
        reason,
        attempts,
    } = oversized_outcome
    else {
        return Err(format!(
            "expected Fallback for oversized CLI stdout, got {oversized_outcome:?}"
        )
        .into());
    };
    assert_eq!(disposition, FallbackDisposition::Reject);
    assert_eq!(attempts, 1);
    assert!(
        reason.contains("exceeded byte limit"),
        "unexpected reason: {reason}"
    );

    // Explicit FallbackReject response resolves cleanly.
    let reject_json = r#"{"schema_version":1,"decision":{"kind":"fallback_reject","reason":"semantic ambiguity"}}"#;
    let explicit_reject_dispatcher = HookDispatcher::new(
        HookTransport::cli(
            "/bin/sh",
            vec!["-c".to_owned(), format!("printf '%s' '{reject_json}'")],
        ),
        HookPolicy::new(Duration::from_secs(5)).with_max_retries(0),
    )?;
    let explicit_outcome = explicit_reject_dispatcher
        .dispatch_conflict_hook(&payload)
        .await?;
    assert_eq!(
        explicit_outcome.into_response(),
        Some(ConflictHookResponse::new(
            ConflictResolutionDecision::FallbackReject {
                reason: "semantic ambiguity".to_owned(),
            }
        ))
    );

    // Cancellation token aborts sleeping subprocess immediately.
    let (cancel_ctrl, cancel_token) = CancelController::pair();
    let cancel_dispatcher = HookDispatcher::new(
        HookTransport::cli("/bin/sh", vec!["-c".to_owned(), "/bin/sleep 30".to_owned()]),
        HookPolicy::new(Duration::from_secs(10)).with_max_retries(0),
    )?;
    let trigger = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel_ctrl.cancel();
    });
    let cancel_outcome = cancel_dispatcher
        .dispatch_conflict_hook_cancellable(&payload, Some(&cancel_token))
        .await?;
    let _ = trigger.await;
    assert!(cancel_outcome.is_fallback());
    Ok(())
}

#[derive(Clone)]
struct RetryWebhookState {
    calls: Arc<AtomicUsize>,
    captured_auth: Arc<Mutex<Option<String>>>,
    captured_custom: Arc<Mutex<Option<String>>>,
    captured_kind: Arc<Mutex<Option<String>>>,
    captured_payload: Arc<Mutex<Option<FailureTriageHookPayload>>>,
}

async fn retry_503_handler(
    State(state): State<RetryWebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let call_num = state.calls.fetch_add(1, Ordering::SeqCst) + 1;
    if let Ok(mut auth) = state.captured_auth.lock() {
        *auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
    }
    if let Ok(mut custom) = state.captured_custom.lock() {
        *custom = headers
            .get("x-hook-trace")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
    }
    if let Ok(mut kind) = state.captured_kind.lock() {
        *kind = headers
            .get("x-dvalin-hook-kind")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
    }
    if let Ok(parsed) = serde_json::from_slice::<FailureTriageHookPayload>(&body)
        && let Ok(mut slot) = state.captured_payload.lock()
    {
        *slot = Some(parsed);
    }

    if call_num == 1 {
        return (StatusCode::SERVICE_UNAVAILABLE, "transient overload").into_response();
    }

    let resp = FailureTriageHookResponse::new(TriageDisposition::RetryTarget {
        reason: "flaky remote fetch".to_owned(),
        backoff_ms: Some(250),
    });
    let json = serde_json::to_string(&resp).unwrap_or_default();
    (StatusCode::OK, json).into_response()
}

#[tokio::test]
async fn webhook_triage_retries_503_then_succeeds_with_retry_target() -> TestResult {
    let state = RetryWebhookState {
        calls: Arc::new(AtomicUsize::new(0)),
        captured_auth: Arc::new(Mutex::new(None)),
        captured_custom: Arc::new(Mutex::new(None)),
        captured_kind: Arc::new(Mutex::new(None)),
        captured_payload: Arc::new(Mutex::new(None)),
    };
    let app = Router::new()
        .route("/hook", post(retry_503_handler))
        .with_state(state.clone());
    let (url, server) = spawn_webhook_server(app).await?;

    let repo = RepoId::parse("dvalin-hooks-test")?;
    let scope = CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read]));
    let payload = sample_triage_payload(scope)?;

    let transport = HookTransport::HttpWebhook {
        url,
        bearer_token: Some("secret-bearer-token".to_owned()),
        headers: BTreeMap::from([("x-hook-trace".to_owned(), "trace-42".to_owned())]),
        max_response_bytes: 64 * 1024,
    };
    let policy = HookPolicy::new(Duration::from_secs(5))
        .with_max_retries(2)
        .with_retry_backoff(Duration::from_millis(15));
    let dispatcher = HookDispatcher::new(transport, policy)?;

    let outcome = dispatcher.dispatch_triage_hook(&payload).await?;
    server.abort();

    let HookOutcome::Resolved {
        response, attempts, ..
    } = outcome
    else {
        return Err(format!("expected Resolved outcome after 503 retry, got {outcome:?}").into());
    };
    assert_eq!(attempts, 2);
    assert_eq!(state.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        response.disposition,
        TriageDisposition::RetryTarget {
            reason: "flaky remote fetch".to_owned(),
            backoff_ms: Some(250),
        }
    );

    assert_eq!(
        state
            .captured_auth
            .lock()
            .map_err(|e| e.to_string())?
            .as_deref(),
        Some("Bearer secret-bearer-token")
    );
    assert_eq!(
        state
            .captured_custom
            .lock()
            .map_err(|e| e.to_string())?
            .as_deref(),
        Some("trace-42")
    );
    assert_eq!(
        state
            .captured_kind
            .lock()
            .map_err(|e| e.to_string())?
            .as_deref(),
        Some("failure_triage")
    );
    assert_eq!(
        *state.captured_payload.lock().map_err(|e| e.to_string())?,
        Some(payload)
    );
    Ok(())
}

#[tokio::test]
async fn webhook_4xx_retries_only_when_explicitly_configured() -> TestResult {
    let repo = RepoId::parse("dvalin-hooks-test")?;
    let scope = CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read]));
    let payload = sample_triage_payload(scope)?;

    // 1. 400 Bad Request is NOT retried by default.
    let bad_req_calls = Arc::new(AtomicUsize::new(0));
    let bad_req_counter = bad_req_calls.clone();
    let app_400 = Router::new().route(
        "/hook",
        post(move || {
            let counter = bad_req_counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                (StatusCode::BAD_REQUEST, "malformed request")
            }
        }),
    );
    let (url_400, srv_400) = spawn_webhook_server(app_400).await?;
    let disp_400 = HookDispatcher::new(
        HookTransport::webhook(url_400),
        HookPolicy::new(Duration::from_secs(5))
            .with_max_retries(3)
            .with_retry_backoff(Duration::from_millis(5)),
    )?;
    let out_400 = disp_400.dispatch_triage_hook(&payload).await?;
    srv_400.abort();
    assert!(matches!(
        out_400,
        HookOutcome::Fallback {
            disposition: FallbackDisposition::Escalate,
            attempts: 1,
            ..
        }
    ));
    assert_eq!(bad_req_calls.load(Ordering::SeqCst), 1);

    // 2. Explicitly configured retryable 429 retries and succeeds.
    let rate_limit_calls = Arc::new(AtomicUsize::new(0));
    let rate_limit_counter = rate_limit_calls.clone();
    let app_429 = Router::new().route(
        "/hook",
        post(move || {
            let counter = rate_limit_counter.clone();
            async move {
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    (StatusCode::TOO_MANY_REQUESTS, "slow down").into_response()
                } else {
                    (
                        StatusCode::OK,
                        r#"{"schema_version":1,"disposition":{"kind":"bisect_and_revert","reason":"deterministic failure"}}"#,
                    )
                        .into_response()
                }
            }
        }),
    );
    let (url_429, srv_429) = spawn_webhook_server(app_429).await?;
    let disp_429 = HookDispatcher::new(
        HookTransport::webhook(url_429),
        HookPolicy::new(Duration::from_secs(5))
            .with_max_retries(2)
            .with_retry_backoff(Duration::from_millis(5))
            .with_retryable_http_statuses(vec![429]),
    )?;
    let out_429 = disp_429.dispatch_triage_hook(&payload).await?;
    srv_429.abort();
    assert!(matches!(
        out_429,
        HookOutcome::Resolved {
            attempts: 2,
            response: FailureTriageHookResponse {
                disposition: TriageDisposition::BisectAndRevert { .. },
                ..
            },
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn webhook_invalid_json_and_oversized_responses_fall_back_safely() -> TestResult {
    let repo = RepoId::parse("dvalin-hooks-test")?;
    let scope = CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read]));
    let payload = sample_triage_payload(scope)?;

    // 1. Invalid JSON response falls back safely without retrying.
    let app_bad_json = Router::new().route(
        "/hook",
        post(|| async { (StatusCode::OK, "{not-valid-json") }),
    );
    let (url_bad_json, srv_bad_json) = spawn_webhook_server(app_bad_json).await?;
    let disp_bad_json = HookDispatcher::new(
        HookTransport::webhook(url_bad_json),
        HookPolicy::new(Duration::from_secs(5)).with_max_retries(2),
    )?;
    let out_bad_json = disp_bad_json.dispatch_triage_hook(&payload).await?;
    srv_bad_json.abort();
    assert!(matches!(
        out_bad_json,
        HookOutcome::Fallback {
            disposition: FallbackDisposition::Escalate,
            attempts: 1,
            ..
        }
    ));

    // 2. Oversized HTTP response body is rejected cleanly and falls back.
    let large_body = "x".repeat(512);
    let app_large = Router::new().route(
        "/hook",
        post(move || {
            let body = large_body.clone();
            async move { (StatusCode::OK, body) }
        }),
    );
    let (url_large, srv_large) = spawn_webhook_server(app_large).await?;
    let disp_large = HookDispatcher::new(
        HookTransport::HttpWebhook {
            url: url_large,
            bearer_token: None,
            headers: BTreeMap::new(),
            max_response_bytes: 128,
        },
        HookPolicy::new(Duration::from_secs(5)).with_max_retries(1),
    )?;
    let out_large = disp_large.dispatch_triage_hook(&payload).await?;
    srv_large.abort();
    let HookOutcome::Fallback {
        disposition,
        reason,
        attempts,
    } = out_large
    else {
        return Err(format!("expected Fallback for oversized HTTP body, got {out_large:?}").into());
    };
    assert_eq!(disposition, FallbackDisposition::Escalate);
    assert_eq!(attempts, 1);
    assert!(
        reason.contains("exceeded byte limit"),
        "unexpected reason: {reason}"
    );
    Ok(())
}

#[tokio::test]
async fn triage_capability_violations_downgrade_to_fallback_disposition() -> TestResult {
    let repo = RepoId::parse("dvalin-hooks-test")?;

    // Case 1: Read-only triage scope attempting ProposeFixPatches is rejected & downgraded.
    let fix_json = r#"{"schema_version":1,"disposition":{"kind":"propose_fix_patches","patches":[{"path":"crates/demo/src/lib.rs","new_content":"fixed"}],"summary":"fix"}}"#;
    let app_triage_patch = Router::new().route(
        "/hook",
        post(move || async move { (StatusCode::OK, fix_json) }),
    );
    let (url_triage, srv_triage) = spawn_webhook_server(app_triage_patch).await?;

    let ro_scope =
        CapabilityScope::new(repo.clone(), Vec::new(), BTreeSet::from([Permission::Read]));
    let ro_triage_payload = sample_triage_payload(ro_scope)?;
    let triage_dispatcher = HookDispatcher::new(
        HookTransport::webhook(url_triage.clone()),
        HookPolicy::new(Duration::from_secs(5)).with_max_retries(2),
    )?;
    let ro_outcome = triage_dispatcher
        .dispatch_triage_hook(&ro_triage_payload)
        .await?;
    let HookOutcome::Fallback {
        disposition,
        reason,
        attempts,
    } = ro_outcome
    else {
        srv_triage.abort();
        return Err(
            format!("expected Fallback for read-only triage patch, got {ro_outcome:?}").into(),
        );
    };
    assert_eq!(disposition, FallbackDisposition::Escalate);
    assert_eq!(attempts, 1);
    assert!(
        reason.contains("capability violation"),
        "unexpected reason: {reason}"
    );

    // Case 2: Write-scoped triage attempting to patch outside allowed path_prefixes is rejected.
    let narrow_scope = CapabilityScope::new(
        repo.clone(),
        vec![CanonicalPath::parse("crates/allowed")?],
        BTreeSet::from([Permission::Read, Permission::Write]),
    );
    let narrow_triage_payload = sample_triage_payload(narrow_scope)?;
    let narrow_outcome = triage_dispatcher
        .dispatch_triage_hook(&narrow_triage_payload)
        .await?;
    srv_triage.abort();
    assert!(matches!(
        narrow_outcome,
        HookOutcome::Fallback {
            disposition: FallbackDisposition::Escalate,
            attempts: 1,
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn conflict_capability_and_traversal_violations_downgrade_to_fallback() -> TestResult {
    let repo = RepoId::parse("dvalin-hooks-test")?;

    // Case 1: Conflict hook patching an unconflicted file inside directory prefix is rejected
    // in strict_capability_check=true mode.
    let unconflicted_patch_json = r#"{"schema_version":1,"decision":{"kind":"propose_patches","patches":[{"path":"crates/demo/src/unrelated.rs","new_content":"sneaky"}],"summary":"sneaky edit"}}"#;
    let app_conflict = Router::new().route(
        "/hook",
        post(move || async move { (StatusCode::OK, unconflicted_patch_json) }),
    );
    let (url_conflict, srv_conflict) = spawn_webhook_server(app_conflict).await?;
    let dir_write_scope = CapabilityScope::new(
        repo.clone(),
        vec![CanonicalPath::parse("crates/demo")?],
        BTreeSet::from([Permission::Read, Permission::Write]),
    );
    let conflict_payload = sample_conflict_payload(None, dir_write_scope)?;
    let strict_conflict_disp = HookDispatcher::new(
        HookTransport::webhook(url_conflict),
        HookPolicy::new(Duration::from_secs(5)).with_strict_capability_check(true),
    )?;
    let conflict_outcome = strict_conflict_disp
        .dispatch_conflict_hook(&conflict_payload)
        .await?;
    srv_conflict.abort();
    let HookOutcome::Fallback {
        disposition: conflict_disp,
        reason: conflict_reason,
        attempts: conflict_attempts,
    } = conflict_outcome
    else {
        return Err(format!(
            "expected Fallback for unconflicted path edit, got {conflict_outcome:?}"
        )
        .into());
    };
    assert_eq!(conflict_disp, FallbackDisposition::Reject);
    assert_eq!(conflict_attempts, 1);
    assert!(conflict_reason.contains("outside conflicted_paths"));

    // Case 4: Traversal path (`../etc/passwd`) in raw webhook JSON fails deserialization cleanly.
    let traversal_json = r#"{"schema_version":1,"decision":{"kind":"propose_patches","patches":[{"path":"../etc/passwd","new_content":"pwn"}],"summary":"bad"}}"#;
    let app_traversal = Router::new().route(
        "/hook",
        post(move || async move { (StatusCode::OK, traversal_json) }),
    );
    let (url_trav, srv_trav) = spawn_webhook_server(app_traversal).await?;
    let admin_scope = CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Admin]));
    let admin_conflict = sample_conflict_payload(None, admin_scope)?;
    let trav_disp = HookDispatcher::new(
        HookTransport::webhook(url_trav),
        HookPolicy::new(Duration::from_secs(5)).with_max_retries(0),
    )?;
    let trav_outcome = trav_disp.dispatch_conflict_hook(&admin_conflict).await?;
    srv_trav.abort();
    assert!(matches!(
        trav_outcome,
        HookOutcome::Fallback {
            disposition: FallbackDisposition::Reject,
            attempts: 1,
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn webhook_timeout_aborts_http_and_returns_fallback() -> TestResult {
    let app = Router::new().route(
        "/hook",
        post(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            (StatusCode::OK, "{}")
        }),
    );
    let (url, server) = spawn_webhook_server(app).await?;

    let repo = RepoId::parse("dvalin-hooks-test")?;
    let scope = CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read]));
    let payload = sample_triage_payload(scope)?;

    let dispatcher = HookDispatcher::new(
        HookTransport::webhook(url),
        HookPolicy::new(Duration::from_millis(80))
            .with_max_retries(0)
            .with_fallback_disposition(FallbackDisposition::Revert),
    )?;

    let start = Instant::now();
    let outcome = dispatcher.dispatch_triage_hook(&payload).await?;
    let elapsed = start.elapsed();
    server.abort();

    assert!(
        elapsed < Duration::from_secs(2),
        "HTTP timeout did not abort promptly: {elapsed:?}"
    );
    let HookOutcome::Fallback {
        disposition,
        reason,
        attempts,
    } = outcome
    else {
        return Err(format!("expected Fallback on HTTP timeout, got {outcome:?}").into());
    };
    assert_eq!(disposition, FallbackDisposition::Revert);
    assert_eq!(attempts, 1);
    assert!(reason.contains("timed out"), "unexpected reason: {reason}");
    Ok(())
}
