//! End-to-end integration test driving `dvalin-cli::CliApp` directly against a live
//! `dvalin-server` (`ServerHandle::spawn` over `rustls` `TLS` + `Ed25519` capability tokens).

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_cli::{
    CheckoutOutput, CliApp, CommitOutput, DiffOutput, InitOutput, LandOutput, SyncOutput,
    WorkspaceListOutput,
};
use dvalin_core::{
    ActorId, CanonicalPath, CapabilityScope, CasStore, ChangesetId, DeltaKind, FileMode,
    MetadataStore, PathDelta, Permission, RefName, RepoId, WorkspaceStatus,
};
use dvalin_forge::action_cache::ActionCache;
use dvalin_forge::dispatcher::{
    CoordinatorClient, CoordinatorClientConfig, DEFAULT_OPERATOR_ENV_CEILING, DispatchSource,
    WorkerDispatcher, WorkerDispatcherConfig,
};
use dvalin_forge::sandbox::SandboxConfig;
use dvalin_forge::worker::{WarmWorkerPool, WorkerPoolConfig};
use dvalin_git_bridge::{GitImportConfig, GitImporter};
use dvalin_proto::v1::{
    AffectedPathsResponse, BlamePathResponse, CliExitCode, CliJsonEnvelope, CommitRequest,
    DiffChangesetsResponse, ForgeJobRecord, ForgeJobSpec, ForgeJobStatus, ForgeJobSubmitRequest,
    ForgeJobSubmitResponse, ForgeTrustTier, ListTreeResponse, LogHistoryResponse, NdjsonEvent,
    ReadFileResponse,
};
use dvalin_server::{
    AuthVerifier, Ed25519Keypair, ServerHandle, ServerState, build_and_persist_snapshot,
    commit_changeset, current_epoch_ms, encode_bearer_token, ensure_rustls_provider,
    generate_keypair, generate_self_signed_tls, load_rustls_server_config, mint_scoped_token,
};
use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};
use dvalin_workspace::{LocalWorkspaceConfig, LocalWorkspaceProvider};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct LiveTlsServer {
    _dir: tempfile::TempDir,
    cas: Arc<LocalNvmeCas>,
    store: Arc<SqliteMetadataStore>,
    issuer: Ed25519Keypair,
    repo: RepoId,
    ca_cert_path: std::path::PathBuf,
    handle: ServerHandle,
}

async fn boot_live_tls_server() -> Result<LiveTlsServer, Box<dyn std::error::Error>> {
    boot_live_tls_server_inner(false).await
}

async fn boot_live_tls_server_inner(
    sqlite_forge_queue: bool,
) -> Result<LiveTlsServer, Box<dyn std::error::Error>> {
    ensure_rustls_provider();
    let dir = tempfile::tempdir()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        dir.path().join("server-cas"),
    ))?);
    let store = Arc::new(
        SqliteMetadataStore::open(SqliteStoreConfig::new(dir.path().join("meta.db"))).await?,
    );
    let issuer = generate_keypair();
    let auth = Arc::new(AuthVerifier::new().with_issuer(issuer.public_key()));
    let mut state = ServerState::new(
        Arc::clone(&cas) as Arc<dyn CasStore>,
        Arc::clone(&store) as Arc<dyn MetadataStore>,
        auth,
    );
    if sqlite_forge_queue {
        state = state.with_sqlite_forge_queue(Arc::clone(&store));
    }

    let bundle = generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    let ca_cert_path = dir.path().join("ca.pem");
    fs::write(&ca_cert_path, bundle.cert_pem.as_bytes())?;
    let tls_cfg = load_rustls_server_config(bundle.cert_pem.as_bytes(), bundle.key_pem.as_bytes())?;

    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    let handle = ServerHandle::spawn(loopback, Some(tls_cfg), state).await?;
    assert!(handle.is_tls());
    assert!(handle.base_url().starts_with("https://"));

    Ok(LiveTlsServer {
        _dir: dir,
        cas,
        store,
        issuer,
        repo: RepoId::parse("dvalin")?,
        ca_cert_path,
        handle,
    })
}

fn mint_token_str(
    issuer: &Ed25519Keypair,
    repo: &RepoId,
    subject: &str,
    permissions: BTreeSet<Permission>,
) -> Result<String, Box<dyn std::error::Error>> {
    let subject_kp = generate_keypair();
    let now = current_epoch_ms();
    let token = mint_scoped_token(
        issuer,
        ActorId::parse("authority:e2e")?,
        ActorId::parse(subject)?,
        subject_kp.public_key(),
        CapabilityScope::new(repo.clone(), Vec::new(), permissions),
        now,
        now + 3_600_000,
    )?;
    Ok(encode_bearer_token(&token)?)
}

async fn seed_initial_commit(
    server: &LiveTlsServer,
) -> Result<ChangesetId, Box<dyn std::error::Error>> {
    let files: &[(&str, FileMode, &[u8])] = &[
        ("README.md", FileMode::Regular, b"# Dvalin E2E\n"),
        (
            "crates/app/src/lib.rs",
            FileMode::Regular,
            b"pub fn version() -> u32 {\n    1\n}\n",
        ),
        (
            "crates/app/run.sh",
            FileMode::Executable,
            b"#!/bin/sh\necho ok\n",
        ),
        ("docs/guide.md", FileMode::Regular, b"# Guide v1\n"),
    ];
    let snap = build_and_persist_snapshot(&*server.cas, files).await?;
    let mut deltas = Vec::with_capacity(files.len());
    for &(raw_path, _, _) in files {
        deltas.push(PathDelta {
            path: CanonicalPath::parse(raw_path)?,
            kind: DeltaKind::Added,
        });
    }
    let resp = commit_changeset(
        &*server.cas,
        &*server.store,
        CommitRequest {
            repo: server.repo.clone(),
            parents: Vec::new(),
            tree: snap.root,
            author: ActorId::parse("agent:seed")?,
            message: "seed initial repository".to_owned(),
            deltas,
            update_ref: Some(RefName::parse("refs/heads/main")?),
            expected_ref_target: None,
        },
    )
    .await?;
    Ok(resp.changeset.id)
}

fn decode_json_data<T: serde::de::DeserializeOwned>(
    stdout: &str,
) -> Result<T, Box<dyn std::error::Error>> {
    let env: CliJsonEnvelope<T> = serde_json::from_str(stdout.trim())?;
    assert!(env.ok, "expected ok=true in JSON envelope: {stdout}");
    Ok(env.data.ok_or("missing data field in JSON envelope")?)
}

async fn init_cli_client(
    cwd: &Path,
    server_url: &str,
    bearer: &str,
    ca_cert_str: &str,
    actor: &str,
) -> Result<CliApp, Box<dyn std::error::Error>> {
    let app = CliApp::new(Some(cwd.to_path_buf()));
    let init_exec = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            bearer,
            "--ca-cert",
            ca_cert_str,
            "init",
            "--repo",
            "dvalin",
            "--actor",
            actor,
            "--branch",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(init_exec.exit_code, CliExitCode::Success);
    let init_out: InitOutput = decode_json_data(&init_exec.stdout)?;
    assert_eq!(init_out.config.repo, Some(RepoId::parse("dvalin")?));
    assert!(init_out.config.ca_cert_path.is_some());
    Ok(app)
}

async fn verify_checkout_and_workspace_list(
    app: &CliApp,
    cwd: &Path,
    cs1: ChangesetId,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let co_exec = app
        .run_args([
            "dvalin",
            "--ndjson",
            "checkout",
            "--sparse",
            "crates/app",
            "--workspace-id",
            "ws-e2e",
        ])
        .await?;
    assert_eq!(co_exec.exit_code, CliExitCode::Success);
    let ndjson: Vec<NdjsonEvent> = co_exec
        .stdout
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        ndjson
            .iter()
            .any(|ev| matches!(ev, NdjsonEvent::WorkspaceMaterialized { base_changeset, .. } if *base_changeset == cs1))
    );

    let ws_path = cwd.join(".dvalin/workspaces/ws-e2e");
    assert!(ws_path.join("crates/app/src/lib.rs").is_file());
    assert!(ws_path.join("crates/app/run.sh").is_file());
    assert!(!ws_path.join("docs/guide.md").exists());

    let list_exec = app
        .run_args(["dvalin", "--json", "workspace", "list"])
        .await?;
    assert_eq!(list_exec.exit_code, CliExitCode::Success);
    let list_out: WorkspaceListOutput = decode_json_data(&list_exec.stdout)?;
    assert_eq!(list_out.workspaces.len(), 1);
    assert!(list_out.workspaces[0].active);
    assert_eq!(list_out.workspaces[0].base_changeset, cs1);
    Ok(ws_path)
}

async fn verify_status_diff_commit_and_land(
    app: &CliApp,
    ws_path: &Path,
    read_only_token: &str,
) -> Result<ChangesetId, Box<dyn std::error::Error>> {
    fs::write(
        ws_path.join("crates/app/src/lib.rs"),
        b"pub fn version() -> u32 {\n    2\n}\n",
    )?;
    fs::write(
        ws_path.join("crates/app/src/extra.rs"),
        b"pub fn greeting() -> &'static str {\n    \"hello from e2e\"\n}\n",
    )?;

    let status_exec = app.run_args(["dvalin", "--json", "status"]).await?;
    assert_eq!(status_exec.exit_code, CliExitCode::Success);
    let status_out: WorkspaceStatus = decode_json_data(&status_exec.stdout)?;
    assert_eq!(status_out.dirty.len(), 2);

    let diff_exec = app.run_args(["dvalin", "--json", "diff"]).await?;
    assert_eq!(diff_exec.exit_code, CliExitCode::Success);
    let diff_out: DiffOutput = decode_json_data(&diff_exec.stdout)?;
    let DiffOutput::Local(local_diff) = diff_out else {
        return Err("expected local diff output".into());
    };
    assert_eq!(local_diff.entries.len(), 2);

    let commit_exec = app
        .run_args([
            "dvalin",
            "--json",
            "commit",
            "--no-update-ref",
            "-m",
            "update lib.rs and add extra.rs",
        ])
        .await?;
    assert_eq!(
        commit_exec.exit_code,
        CliExitCode::Success,
        "commit failed: stdout={} stderr={}",
        commit_exec.stdout,
        commit_exec.stderr
    );
    let commit_out: CommitOutput = decode_json_data(&commit_exec.stdout)?;
    let cs2 = commit_out.changeset.id;
    assert!(commit_out.uploaded_objects > 0);

    let clean_status = app.run_args(["dvalin", "--json", "status"]).await?;
    let clean_out: WorkspaceStatus = decode_json_data(&clean_status.stdout)?;
    assert_eq!(clean_out.dirty.len(), 0);

    let denied_land = app
        .run_args([
            "dvalin",
            "--json",
            "--token",
            read_only_token,
            "land",
            "--changeset",
            &cs2.to_hex(),
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(denied_land.exit_code, CliExitCode::AuthDenied);

    let land_exec = app
        .run_args([
            "dvalin",
            "--json",
            "land",
            "--changeset",
            &cs2.to_hex(),
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(land_exec.exit_code, CliExitCode::Success);
    let land_out: LandOutput = decode_json_data(&land_exec.stdout)?;
    assert_eq!(land_out.head, cs2);
    Ok(cs2)
}

async fn run_second_client_and_sync_first(
    app_a: &CliApp,
    ws_a_path: &Path,
    server: &LiveTlsServer,
    bearer_b: &str,
    ca_cert_str: &str,
    cs1: ChangesetId,
    cs2: ChangesetId,
) -> Result<ChangesetId, Box<dyn std::error::Error>> {
    let dir_b = tempfile::tempdir()?;
    let app_b = init_cli_client(
        dir_b.path(),
        &server.handle.base_url(),
        bearer_b,
        ca_cert_str,
        "agent:e2e-b",
    )
    .await?;

    let co_b = app_b
        .run_args([
            "dvalin",
            "--json",
            "checkout",
            "--ref",
            "refs/heads/main",
            "--workspace-id",
            "ws-b",
        ])
        .await?;
    assert_eq!(co_b.exit_code, CliExitCode::Success);
    let co_b_out: CheckoutOutput = decode_json_data(&co_b.stdout)?;
    assert_eq!(co_b_out.base_changeset, cs2);

    let ws_b_path = dir_b.path().join(".dvalin/workspaces/ws-b");
    fs::write(
        ws_b_path.join("docs/guide.md"),
        b"# Guide v2 (from client B)\n",
    )?;

    let commit_b = app_b
        .run_args([
            "dvalin",
            "--json",
            "commit",
            "--no-update-ref",
            "-m",
            "update guide",
        ])
        .await?;
    assert_eq!(commit_b.exit_code, CliExitCode::Success);
    let cs3 = decode_json_data::<CommitOutput>(&commit_b.stdout)?
        .changeset
        .id;

    let land_b = app_b
        .run_args([
            "dvalin",
            "--json",
            "land",
            "--changeset",
            &cs3.to_hex(),
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(land_b.exit_code, CliExitCode::Success);
    let merged_head = decode_json_data::<LandOutput>(&land_b.stdout)?.head;

    verify_conflict_land_from_base(&app_b, dir_b.path(), cs1).await?;

    // Sync client A cleanly onto `merged_head` and widen sparse checkout to include `docs`.
    let sync_exec = app_a
        .run_args(["dvalin", "--json", "sync", "--sparse", "crates/app", "docs"])
        .await?;
    assert_eq!(sync_exec.exit_code, CliExitCode::Success);
    let sync_out: SyncOutput = decode_json_data(&sync_exec.stdout)?;
    assert!(sync_out.updated);
    assert_eq!(sync_out.head_changeset, merged_head);
    assert!(sync_out.downloaded_objects > 0);
    assert_eq!(
        fs::read_to_string(ws_a_path.join("docs/guide.md"))?,
        "# Guide v2 (from client B)\n"
    );

    Ok(merged_head)
}

async fn verify_conflict_land_from_base(
    app_b: &CliApp,
    dir_b: &Path,
    cs1: ChangesetId,
) -> TestResult {
    let conflict_co = app_b
        .run_args([
            "dvalin",
            "--json",
            "workspace",
            "create",
            "ws-conflict",
            "--changeset",
            &cs1.to_hex(),
            "--activate",
        ])
        .await?;
    assert_eq!(conflict_co.exit_code, CliExitCode::Success);
    let conflict_ws = dir_b.join(".dvalin/workspaces/ws-conflict");
    fs::write(
        conflict_ws.join("crates/app/src/lib.rs"),
        b"pub fn version() -> u32 {\n    999\n}\n",
    )?;
    let conflict_commit = app_b
        .run_args([
            "dvalin",
            "--json",
            "commit",
            "--no-update-ref",
            "-m",
            "conflicting edit",
        ])
        .await?;
    assert_eq!(conflict_commit.exit_code, CliExitCode::Success);
    let cs_conflict = decode_json_data::<CommitOutput>(&conflict_commit.stdout)?
        .changeset
        .id;

    let conflict_land = app_b
        .run_args([
            "dvalin",
            "--json",
            "land",
            "--changeset",
            &cs_conflict.to_hex(),
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(conflict_land.exit_code, CliExitCode::Conflict);
    Ok(())
}

async fn run_checkout_free_query<T: serde::de::DeserializeOwned>(
    app: &CliApp,
    server_url: &str,
    bearer: &str,
    ca_cert_str: &str,
    query_args: &[&str],
) -> Result<T, Box<dyn std::error::Error>> {
    let mut args = vec![
        "dvalin",
        "--json",
        "--server",
        server_url,
        "--token",
        bearer,
        "--ca-cert",
        ca_cert_str,
        "query",
    ];
    args.extend_from_slice(query_args);
    let exec = app.run_args(args).await?;
    assert_eq!(exec.exit_code, CliExitCode::Success);
    decode_json_data(&exec.stdout)
}

async fn verify_checkout_free_queries(
    server_url: &str,
    bearer: &str,
    ca_cert_str: &str,
    cs1: ChangesetId,
    final_head: ChangesetId,
) -> TestResult {
    let query_dir = tempfile::tempdir()?;
    let query_app = CliApp::new(Some(query_dir.path().to_path_buf()));

    verify_read_and_tree_queries(&query_app, server_url, bearer, ca_cert_str).await?;
    verify_diff_history_blame_affected(
        &query_app,
        server_url,
        bearer,
        ca_cert_str,
        cs1,
        final_head,
    )
    .await?;
    assert!(!query_dir.path().join(".dvalin").exists());
    Ok(())
}

async fn verify_read_and_tree_queries(
    query_app: &CliApp,
    server_url: &str,
    bearer: &str,
    ca_cert_str: &str,
) -> TestResult {
    let read_out: ReadFileResponse = run_checkout_free_query(
        query_app,
        server_url,
        bearer,
        ca_cert_str,
        &[
            "read",
            "--repo",
            "dvalin",
            "--ref",
            "refs/heads/main",
            "crates/app/src/extra.rs",
        ],
    )
    .await?;
    assert_eq!(
        String::from_utf8(read_out.data)?,
        "pub fn greeting() -> &'static str {\n    \"hello from e2e\"\n}\n"
    );

    let tree_out: ListTreeResponse = run_checkout_free_query(
        query_app,
        server_url,
        bearer,
        ca_cert_str,
        &[
            "tree",
            "--repo",
            "dvalin",
            "--ref",
            "refs/heads/main",
            "--recursive",
        ],
    )
    .await?;
    assert!(
        tree_out
            .entries
            .iter()
            .any(|item| item.path.as_str() == "crates/app/src/extra.rs")
    );
    Ok(())
}

async fn verify_diff_history_blame_affected(
    query_app: &CliApp,
    server_url: &str,
    bearer: &str,
    ca_cert_str: &str,
    cs1: ChangesetId,
    final_head: ChangesetId,
) -> TestResult {
    let cs1_hex = cs1.to_hex();
    let final_hex = final_head.to_hex();
    let diff_out: DiffChangesetsResponse = run_checkout_free_query(
        query_app,
        server_url,
        bearer,
        ca_cert_str,
        &[
            "diff", "--repo", "dvalin", "--base", &cs1_hex, "--target", &final_hex,
        ],
    )
    .await?;
    assert!(
        diff_out
            .deltas
            .iter()
            .any(|d| d.path.as_str() == "docs/guide.md")
    );

    let history_out: LogHistoryResponse = run_checkout_free_query(
        query_app,
        server_url,
        bearer,
        ca_cert_str,
        &[
            "history",
            "--repo",
            "dvalin",
            "--ref",
            "refs/heads/main",
            "--limit",
            "10",
        ],
    )
    .await?;
    assert!(history_out.changesets.len() >= 3);

    let blame_out: BlamePathResponse = run_checkout_free_query(
        query_app,
        server_url,
        bearer,
        ca_cert_str,
        &[
            "blame",
            "--repo",
            "dvalin",
            "--ref",
            "refs/heads/main",
            "crates/app/src/lib.rs",
        ],
    )
    .await?;
    assert!(blame_out.entries.len() >= 2);

    let affected_out: AffectedPathsResponse = run_checkout_free_query(
        query_app,
        server_url,
        bearer,
        ca_cert_str,
        &[
            "affected",
            "--repo",
            "dvalin",
            "--base",
            &cs1_hex,
            "--candidate",
            &final_hex,
        ],
    )
    .await?;
    assert_ne!(affected_out.deltas.len(), 0);
    assert_ne!(affected_out.subtrees.len(), 0);
    Ok(())
}

#[tokio::test]
async fn live_tls_server_and_cli_app_full_lifecycle_e2e() -> TestResult {
    let server = boot_live_tls_server().await?;
    let cs1 = seed_initial_commit(&server).await?;

    let full_perms = BTreeSet::from([Permission::Read, Permission::Write, Permission::Land]);
    let bearer_a = mint_token_str(
        &server.issuer,
        &server.repo,
        "agent:e2e-a",
        full_perms.clone(),
    )?;
    let bearer_b = mint_token_str(&server.issuer, &server.repo, "agent:e2e-b", full_perms)?;
    let read_only = mint_token_str(
        &server.issuer,
        &server.repo,
        "agent:e2e-ro",
        BTreeSet::from([Permission::Read]),
    )?;

    let ca_cert_str = server
        .ca_cert_path
        .to_str()
        .ok_or("non-UTF-8 CA certificate path")?;
    let server_url = server.handle.base_url();

    let dir_a = tempfile::tempdir()?;
    let app_a = init_cli_client(
        dir_a.path(),
        &server_url,
        &bearer_a,
        ca_cert_str,
        "agent:e2e-a",
    )
    .await?;
    let ws_a_path = verify_checkout_and_workspace_list(&app_a, dir_a.path(), cs1).await?;
    let cs2 = verify_status_diff_commit_and_land(&app_a, &ws_a_path, &read_only).await?;
    let final_head = run_second_client_and_sync_first(
        &app_a,
        &ws_a_path,
        &server,
        &bearer_b,
        ca_cert_str,
        cs1,
        cs2,
    )
    .await?;

    verify_checkout_free_queries(&server_url, &bearer_a, ca_cert_str, cs1, final_head).await?;

    server.handle.shutdown().await?;
    Ok(())
}

fn run_git_cmd(repo: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn seed_git_repo_with_forge_commits(
    git_dir: &Path,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    fs::create_dir_all(git_dir.join("src"))?;
    run_git_cmd(git_dir, &["init", "-b", "main"])?;
    run_git_cmd(git_dir, &["config", "user.name", "Dvalin Pilot"])?;
    run_git_cmd(git_dir, &["config", "user.email", "pilot@example.org"])?;

    fs::write(git_dir.join("README.md"), b"# Pilot Repository\n")?;
    fs::write(
        git_dir.join("src/lib.rs"),
        b"pub fn pilot_v() -> u32 { 1 }\n",
    )?;
    fs::write(
        git_dir.join("dvalin.toml"),
        r#"[forge]
default_timeout_secs = 30

[targets.check-src]
tier = "fast"
sources = ["src/**/*.rs"]
outputs = ["out/stamp.txt"]
command = ["/bin/sh", "-c", "mkdir -p out && cat src/lib.rs > out/stamp.txt"]
"#,
    )?;
    run_git_cmd(git_dir, &["add", "-A"])?;
    run_git_cmd(git_dir, &["commit", "-m", "initial forge repo"])?;
    let c1_sha = run_git_cmd(git_dir, &["rev-parse", "HEAD"])?;

    fs::write(
        git_dir.join("src/lib.rs"),
        b"pub fn pilot_v() -> u32 { 2 }\n",
    )?;
    run_git_cmd(git_dir, &["add", "src/lib.rs"])?;
    run_git_cmd(git_dir, &["commit", "-m", "update lib.rs"])?;
    let c2_sha = run_git_cmd(git_dir, &["rev-parse", "HEAD"])?;

    Ok((c1_sha, c2_sha))
}

fn build_tls_test_http(ca_cert_path: &Path) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    let pem = fs::read(ca_cert_path)?;
    let cert = reqwest::Certificate::from_pem(&pem)?;
    Ok(reqwest::Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .add_root_certificate(cert)
        .build()?)
}

struct PilotWorkerHarness {
    pool: WarmWorkerPool,
    dispatcher: WorkerDispatcher,
    cache_dir: std::path::PathBuf,
}

fn build_pilot_worker_dispatcher(
    base_url: &str,
    ca_cert_path: &Path,
    bearer: &str,
    worker_root: &Path,
) -> Result<PilotWorkerHarness, Box<dyn std::error::Error>> {
    let worker_cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        worker_root.join("worker-cas"),
    ))?);
    let cache_dir = worker_root.join("worker-cache");
    let ws_dir = worker_root.join("worker-workspaces");
    let action_cache = ActionCache::new(&cache_dir, Arc::clone(&worker_cas) as Arc<dyn CasStore>)?;
    let ws_provider = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        &cache_dir, &ws_dir,
    )));
    let ceiling: Vec<String> = DEFAULT_OPERATOR_ENV_CEILING
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let sandbox = SandboxConfig::new(std::time::Duration::from_secs(10))
        .with_env_ceiling_allowlist(Some(ceiling));
    let pool = WarmWorkerPool::new(
        WorkerPoolConfig::new(1).with_default_sandbox(sandbox),
        Arc::clone(&worker_cas) as Arc<dyn CasStore>,
        ws_provider,
    )?;
    let client = CoordinatorClient::new(
        CoordinatorClientConfig::new(base_url)
            .with_token(Some(bearer.to_owned()))
            .with_ca_cert_path(Some(ca_cert_path.to_path_buf())),
    )?;
    let dispatcher = WorkerDispatcher::new(
        WorkerDispatcherConfig::new("pilot-worker-1")
            .with_lease_secs(30)
            .with_heartbeat_interval(std::time::Duration::from_millis(100)),
        DispatchSource::Coordinator(client),
        Arc::clone(&worker_cas) as Arc<dyn CasStore>,
        action_cache,
        pool.clone(),
    )?;
    Ok(PilotWorkerHarness {
        pool,
        dispatcher,
        cache_dir,
    })
}

async fn submit_forge_job_http(
    http: &reqwest::Client,
    base_url: &str,
    bearer: &str,
    spec: ForgeJobSpec,
) -> Result<ForgeJobRecord, Box<dyn std::error::Error>> {
    let payload = serde_json::to_vec(&ForgeJobSubmitRequest { spec })?;
    let resp = http
        .post(format!("{base_url}/v1/forge/jobs"))
        .bearer_auth(bearer)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload)
        .send()
        .await?;
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let bytes = resp.bytes().await?;
    let body: ForgeJobSubmitResponse = serde_json::from_slice(&bytes)?;
    Ok(body.job)
}

#[tokio::test]
async fn live_git_import_dvalind_and_worker_dispatcher_e2e() -> TestResult {
    let server = boot_live_tls_server_inner(true).await?;
    let git_dir = tempfile::tempdir()?;
    let (c1_sha, c2_sha) = seed_git_repo_with_forge_commits(git_dir.path())?;

    let importer = GitImporter::new(
        Arc::clone(&server.cas) as Arc<dyn CasStore>,
        Arc::clone(&server.store) as Arc<dyn MetadataStore>,
    );
    let report = importer
        .import(&GitImportConfig::new(server.repo.clone(), git_dir.path()))
        .await?;
    assert_eq!(report.commits_imported, 2);

    let c1_cs = report
        .changeset_for_git(&c1_sha)
        .ok_or("missing imported c1 changeset")?;
    let c2_cs = report
        .changeset_for_git(&c2_sha)
        .ok_or("missing imported c2 changeset")?;
    let base_tree = server
        .store
        .get_changeset(&server.repo, &c1_cs)
        .await?
        .ok_or("missing c1 changeset in sqlite")?
        .changeset
        .tree;
    let head_tree = server
        .store
        .get_changeset(&server.repo, &c2_cs)
        .await?
        .ok_or("missing c2 changeset in sqlite")?
        .changeset
        .tree;

    let worker_bearer = mint_token_str(
        &server.issuer,
        &server.repo,
        "agent:forge-worker",
        BTreeSet::from([Permission::Read, Permission::Write, Permission::Worker]),
    )?;
    let http = build_tls_test_http(&server.ca_cert_path)?;
    let base_url = server.handle.base_url();

    let job_spec = ForgeJobSpec {
        repo: server.repo.clone(),
        target_ref: RefName::parse("refs/heads/main")?,
        base_tree: Some(base_tree),
        head_tree,
        trust_tier: ForgeTrustTier::Pr,
        requested_by: ActorId::parse("agent:forge-worker")?,
        targets: Vec::new(),
    };
    let queued_job =
        submit_forge_job_http(&http, &base_url, &worker_bearer, job_spec.clone()).await?;
    assert_eq!(queued_job.status, ForgeJobStatus::Queued);

    let worker_root = tempfile::tempdir()?;
    let worker = build_pilot_worker_dispatcher(
        &base_url,
        &server.ca_cert_path,
        &worker_bearer,
        worker_root.path(),
    )?;

    let first_reports = worker.dispatcher.run_once(4).await?;
    assert_eq!(first_reports.len(), 1);
    assert_eq!(first_reports[0].job_id, queued_job.job_id);
    assert_eq!(first_reports[0].status, ForgeJobStatus::Passed);
    assert!(first_reports[0].cas_objects_synced > 0);
    assert_eq!(first_reports[0].outcomes.len(), 1);
    assert_eq!(first_reports[0].outcomes[0].target_name, "check-src");
    assert_eq!(first_reports[0].outcomes[0].exit_code, 0);
    assert!(!first_reports[0].outcomes[0].cache_hit);

    let get_resp = http
        .get(format!("{base_url}/v1/forge/jobs/{}", queued_job.job_id))
        .bearer_auth(&worker_bearer)
        .send()
        .await?;
    assert_eq!(get_resp.status(), reqwest::StatusCode::OK);
    let get_bytes = get_resp.bytes().await?;
    let stored_record: ForgeJobRecord = serde_json::from_slice(&get_bytes)?;
    assert_eq!(stored_record.status, ForgeJobStatus::Passed);
    assert_eq!(stored_record.outcomes, first_reports[0].outcomes);

    // Second identical PR job must hit the PR cache tier without polluting `actions/main/`.
    let second_job = submit_forge_job_http(&http, &base_url, &worker_bearer, job_spec).await?;
    let second_reports = worker.dispatcher.run_once(4).await?;
    assert_eq!(second_reports.len(), 1);
    assert_eq!(second_reports[0].job_id, second_job.job_id);
    assert_eq!(second_reports[0].status, ForgeJobStatus::Passed);
    assert!(second_reports[0].outcomes[0].cache_hit);

    let main_tier_dir = worker.cache_dir.join("actions/main");
    let main_tier_empty = !main_tier_dir.exists() || fs::read_dir(&main_tier_dir)?.next().is_none();
    assert!(
        main_tier_empty,
        "PullRequest job must not write entries into Main trust tier `{}`",
        main_tier_dir.display()
    );

    worker.pool.shutdown().await?;
    server.handle.shutdown().await?;
    Ok(())
}
