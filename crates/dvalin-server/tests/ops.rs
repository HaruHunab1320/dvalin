//! Integration tests for Prometheus `/metrics`, online CAS GC root discovery, and `dvalind` ops CLI (`M5-B1`).

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dvalin_cas::{GcReport, LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CapabilityScope, CasStore, ChangesetId, DeltaKind, EntryKind,
    FileMode, MetadataStore, ObjectId, PathDelta, Permission, RefName, RepoId, Tree, TreeEntry,
    TreeId, WorkspaceId, WorkspaceLease,
};
use dvalin_proto::v1::{
    CasStreamFrame, CommitRequest, CommitResponse, GetBatchRequest, HasManyRequest,
    HasManyResponse, LandRequest, LandResponse, ObjectEncoding, PutBatchResponse,
};
use dvalin_server::{
    AuthVerifier, Ed25519Keypair, GcPolicyConfig, ServerHandle, ServerMetrics, ServerState,
    build_and_persist_snapshot, collect_reachable_roots, commit_changeset, current_epoch_ms,
    encode_bearer_token, generate_keypair, mint_scoped_token, record_audit_event, run_online_gc,
};
use dvalin_store::{BackupReport, RestoreReport, SqliteMetadataStore, SqliteStoreConfig};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

type TestResult = Result<(), Box<dyn Error>>;

fn mint_token_with_perms(
    issuer: &Ed25519Keypair,
    repo: &RepoId,
    subject: &str,
    permissions: BTreeSet<Permission>,
) -> Result<String, Box<dyn Error>> {
    let subj_kp = generate_keypair();
    let now = current_epoch_ms();
    let tok = mint_scoped_token(
        issuer,
        ActorId::parse("authority:ops-test")?,
        ActorId::parse(subject)?,
        subj_kp.public_key(),
        CapabilityScope::new(repo.clone(), Vec::new(), permissions),
        now,
        now + 300_000,
    )?;
    Ok(encode_bearer_token(&tok)?)
}

fn mint_token(
    issuer: &Ed25519Keypair,
    repo: &RepoId,
    subject: &str,
) -> Result<String, Box<dyn Error>> {
    mint_token_with_perms(
        issuer,
        repo,
        subject,
        BTreeSet::from([
            Permission::Read,
            Permission::Write,
            Permission::Land,
            Permission::Worker,
        ]),
    )
}

async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    bearer: &str,
    body: &Req,
) -> Result<(reqwest::StatusCode, Resp), Box<dyn Error>> {
    let resp = client
        .post(url)
        .bearer_auth(bearer)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(body)?)
        .send()
        .await?;
    let status = resp.status();
    let raw = resp.bytes().await?;
    let parsed: Resp = serde_json::from_slice(&raw)?;
    Ok((status, parsed))
}

async fn post_status<Req: Serialize>(
    client: &reqwest::Client,
    url: &str,
    bearer: &str,
    body: &Req,
) -> Result<reqwest::StatusCode, Box<dyn Error>> {
    let resp = client
        .post(url)
        .bearer_auth(bearer)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(body)?)
        .send()
        .await?;
    Ok(resp.status())
}

fn backdate_object(cas: &LocalNvmeCas, id: &ObjectId, age: Duration) -> Result<(), Box<dyn Error>> {
    let path = cas.shard_path(id);
    let target = SystemTime::now()
        .checked_sub(age)
        .ok_or("clock underflow")?;
    OpenOptions::new()
        .write(true)
        .open(path)?
        .set_modified(target)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn store_single_file_commit(
    cas: &LocalNvmeCas,
    store: &SqliteMetadataStore,
    repo: &RepoId,
    parents: Vec<ChangesetId>,
    path: &str,
    content: &[u8],
    update_ref: Option<RefName>,
    expected_ref_target: Option<ChangesetId>,
) -> Result<(ChangesetId, BlobId, TreeId), Box<dyn Error>> {
    let snap = build_and_persist_snapshot(cas, &[(path, FileMode::Regular, content)]).await?;
    let blob_id = BlobId::hash_bytes(content);
    let resp = commit_changeset(
        cas,
        store,
        CommitRequest {
            repo: repo.clone(),
            parents,
            tree: snap.root,
            author: ActorId::parse("agent:gc-seeder")?,
            message: format!("commit {path}"),
            deltas: vec![PathDelta {
                path: CanonicalPath::parse(path)?,
                kind: DeltaKind::Added,
            }],
            update_ref,
            expected_ref_target,
        },
    )
    .await?;
    Ok((resp.changeset.id, blob_id, snap.root))
}

async fn drive_cas_requests(
    client: &reqwest::Client,
    base_url: &str,
    bearer: &str,
    repo: &RepoId,
) -> Result<(BlobId, TreeId), Box<dyn Error>> {
    let blob_bytes = b"metrics-blob-data";
    let blob_id = BlobId::hash_bytes(blob_bytes);
    let mut tree = Tree::new();
    tree.insert(TreeEntry::new(
        "hello.txt",
        EntryKind::Blob {
            id: blob_id,
            size: u64::try_from(blob_bytes.len())?,
        },
        FileMode::Regular,
    )?)?;
    let tree_id = tree.compute_id()?;
    let tree_bytes = tree.canonical_bytes()?;

    let frames = vec![
        CasStreamFrame::Header {
            id: ObjectId::Blob(blob_id),
            uncompressed_size: u64::try_from(blob_bytes.len())?,
            encoding: ObjectEncoding::Raw,
        },
        CasStreamFrame::Chunk {
            id: ObjectId::Blob(blob_id),
            chunk_index: 0,
            data: blob_bytes.to_vec(),
        },
        CasStreamFrame::EndOfObject {
            id: ObjectId::Blob(blob_id),
        },
        CasStreamFrame::Header {
            id: ObjectId::Tree(tree_id),
            uncompressed_size: u64::try_from(tree_bytes.len())?,
            encoding: ObjectEncoding::Raw,
        },
        CasStreamFrame::Chunk {
            id: ObjectId::Tree(tree_id),
            chunk_index: 0,
            data: tree_bytes,
        },
        CasStreamFrame::EndOfObject {
            id: ObjectId::Tree(tree_id),
        },
        CasStreamFrame::Done { object_count: 2 },
    ];
    let (put_status, _put_body): (_, PutBatchResponse) = post_json(
        client,
        &format!("{base_url}/v1/cas/put-batch"),
        bearer,
        &frames,
    )
    .await?;
    assert_eq!(put_status, reqwest::StatusCode::OK);

    let missing_blob = BlobId::hash_bytes(b"absent-blob");
    let (has_status, has_body): (_, HasManyResponse) = post_json(
        client,
        &format!("{base_url}/v1/cas/has-many"),
        bearer,
        &HasManyRequest {
            repo: repo.clone(),
            ids: vec![
                ObjectId::Blob(blob_id),
                ObjectId::Tree(tree_id),
                ObjectId::Blob(missing_blob),
            ],
        },
    )
    .await?;
    assert_eq!(has_status, reqwest::StatusCode::OK);
    assert_eq!(has_body.present.len(), 2);
    assert_eq!(has_body.missing.len(), 1);

    let get_ok = post_status(
        client,
        &format!("{base_url}/v1/cas/get-batch"),
        bearer,
        &GetBatchRequest {
            repo: repo.clone(),
            ids: vec![ObjectId::Blob(blob_id)],
            preferred_encoding: ObjectEncoding::Raw,
        },
    )
    .await?;
    assert_eq!(get_ok, reqwest::StatusCode::OK);

    let get_miss = post_status(
        client,
        &format!("{base_url}/v1/cas/get-batch"),
        bearer,
        &GetBatchRequest {
            repo: repo.clone(),
            ids: vec![ObjectId::Blob(missing_blob)],
            preferred_encoding: ObjectEncoding::Raw,
        },
    )
    .await?;
    assert_eq!(get_miss, reqwest::StatusCode::NOT_FOUND);

    Ok((blob_id, tree_id))
}

async fn upload_snapshot_for_repo(
    client: &reqwest::Client,
    base_url: &str,
    bearer: &str,
    snap: &dvalin_core::MerkleTreeSnapshot,
    files: &[(&str, FileMode, &[u8])],
) -> Result<(), Box<dyn Error>> {
    let mut frames = Vec::new();
    let mut count = 0_u64;
    for &(_, _, bytes) in files {
        let blob_id = BlobId::hash_bytes(bytes);
        let obj_id = ObjectId::Blob(blob_id);
        frames.push(CasStreamFrame::Header {
            id: obj_id,
            uncompressed_size: u64::try_from(bytes.len())?,
            encoding: ObjectEncoding::Raw,
        });
        if !bytes.is_empty() {
            frames.push(CasStreamFrame::Chunk {
                id: obj_id,
                chunk_index: 0,
                data: bytes.to_vec(),
            });
        }
        frames.push(CasStreamFrame::EndOfObject { id: obj_id });
        count = count.saturating_add(1);
    }
    for (tree_id, tree) in &snap.trees {
        let tree_bytes = tree.canonical_bytes()?;
        let obj_id = ObjectId::Tree(*tree_id);
        frames.push(CasStreamFrame::Header {
            id: obj_id,
            uncompressed_size: u64::try_from(tree_bytes.len())?,
            encoding: ObjectEncoding::Raw,
        });
        frames.push(CasStreamFrame::Chunk {
            id: obj_id,
            chunk_index: 0,
            data: tree_bytes,
        });
        frames.push(CasStreamFrame::EndOfObject { id: obj_id });
        count = count.saturating_add(1);
    }
    frames.push(CasStreamFrame::Done {
        object_count: count,
    });
    let (status, _): (_, PutBatchResponse) = post_json(
        client,
        &format!("{base_url}/v1/cas/put-batch"),
        bearer,
        &frames,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    Ok(())
}

async fn drive_vcs_commit_and_land(
    client: &reqwest::Client,
    base_url: &str,
    bearer: &str,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    base_tree: TreeId,
) -> Result<(ChangesetId, RefName), Box<dyn Error>> {
    let main_ref = RefName::parse("refs/heads/main")?;
    let (c1_status, c1): (_, CommitResponse) = post_json(
        client,
        &format!("{base_url}/v1/vcs/commit"),
        bearer,
        &CommitRequest {
            repo: repo.clone(),
            parents: Vec::new(),
            tree: base_tree,
            author: ActorId::parse("agent:metrics")?,
            message: "base commit".to_owned(),
            deltas: vec![PathDelta {
                path: CanonicalPath::parse("hello.txt")?,
                kind: DeltaKind::Added,
            }],
            update_ref: Some(main_ref.clone()),
            expected_ref_target: None,
        },
    )
    .await?;
    assert_eq!(c1_status, reqwest::StatusCode::OK);

    let conflict_commit = post_status(
        client,
        &format!("{base_url}/v1/vcs/commit"),
        bearer,
        &CommitRequest {
            repo: repo.clone(),
            parents: vec![c1.changeset.id],
            tree: base_tree,
            author: ActorId::parse("agent:metrics")?,
            message: "stale expected ref".to_owned(),
            deltas: Vec::new(),
            update_ref: Some(main_ref.clone()),
            expected_ref_target: None,
        },
    )
    .await?;
    assert_eq!(conflict_commit, reqwest::StatusCode::CONFLICT);

    let snap2 =
        build_and_persist_snapshot(cas, &[("hello.txt", FileMode::Regular, b"v2\n")]).await?;
    upload_snapshot_for_repo(
        client,
        base_url,
        bearer,
        &snap2,
        &[("hello.txt", FileMode::Regular, b"v2\n")],
    )
    .await?;
    let (c2_status, c2): (_, CommitResponse) = post_json(
        client,
        &format!("{base_url}/v1/vcs/commit"),
        bearer,
        &CommitRequest {
            repo: repo.clone(),
            parents: vec![c1.changeset.id],
            tree: snap2.root,
            author: ActorId::parse("agent:metrics")?,
            message: "advance hello".to_owned(),
            deltas: vec![PathDelta {
                path: CanonicalPath::parse("hello.txt")?,
                kind: DeltaKind::Modified,
            }],
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?;
    assert_eq!(c2_status, reqwest::StatusCode::OK);

    let (land_status, land_body): (_, LandResponse) = post_json(
        client,
        &format!("{base_url}/v1/vcs/land"),
        bearer,
        &LandRequest {
            repo: repo.clone(),
            changeset: c2.changeset.id,
            target_ref: main_ref.clone(),
            expected_head: Some(c1.changeset.id),
            author: ActorId::parse("agent:metrics")?,
        },
    )
    .await?;
    assert_eq!(land_status, reqwest::StatusCode::OK);
    assert!(matches!(land_body, LandResponse::Landed { .. }));

    Ok((c1.changeset.id, main_ref))
}

async fn drive_vcs_requests(
    client: &reqwest::Client,
    base_url: &str,
    bearer: &str,
    cas: &LocalNvmeCas,
    store: &SqliteMetadataStore,
    repo: &RepoId,
    base_tree: TreeId,
) -> Result<(), Box<dyn Error>> {
    let (c1_id, main_ref) =
        drive_vcs_commit_and_land(client, base_url, bearer, cas, repo, base_tree).await?;

    let snap_conflict =
        build_and_persist_snapshot(cas, &[("hello.txt", FileMode::Regular, b"conflict-v3\n")])
            .await?;
    let c3 = commit_changeset(
        cas,
        store,
        CommitRequest {
            repo: repo.clone(),
            parents: vec![c1_id],
            tree: snap_conflict.root,
            author: ActorId::parse("agent:metrics")?,
            message: "conflicting edit".to_owned(),
            deltas: vec![PathDelta {
                path: CanonicalPath::parse("hello.txt")?,
                kind: DeltaKind::Modified,
            }],
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?;
    let (land_conflict_status, land_conflict_body): (_, LandResponse) = post_json(
        client,
        &format!("{base_url}/v1/vcs/land"),
        bearer,
        &LandRequest {
            repo: repo.clone(),
            changeset: c3.changeset.id,
            target_ref: main_ref,
            expected_head: None,
            author: ActorId::parse("agent:metrics")?,
        },
    )
    .await?;
    assert_eq!(land_conflict_status, reqwest::StatusCode::OK);
    assert!(matches!(land_conflict_body, LandResponse::Conflicts { .. }));

    Ok(())
}

#[tokio::test]
async fn prometheus_metrics_endpoint_tracks_cas_http_and_vcs_counters() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        dir.path().join("cas"),
    ))?);
    let store = Arc::new(
        SqliteMetadataStore::open(SqliteStoreConfig::new(dir.path().join("meta.db"))).await?,
    );
    let issuer = generate_keypair();
    let auth = Arc::new(AuthVerifier::new().with_issuer(issuer.public_key()));
    let metrics = Arc::new(ServerMetrics::new());
    let state = ServerState::new(Arc::clone(&cas) as _, Arc::clone(&store) as _, auth)
        .with_metrics(Arc::clone(&metrics));

    let server = ServerHandle::spawn_test_server(None, state).await?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .build()?;
    let repo = RepoId::parse("dvalin")?;
    let bearer = mint_token(&issuer, &repo, "agent:metrics")?;
    let read_only_bearer = mint_token_with_perms(
        &issuer,
        &repo,
        "agent:reader",
        BTreeSet::from([Permission::Read]),
    )?;

    let (_blob_id, tree_id) =
        drive_cas_requests(&client, &server.base_url(), &bearer, &repo).await?;
    drive_vcs_requests(
        &client,
        &server.base_url(),
        &bearer,
        &cas,
        &store,
        &repo,
        tree_id,
    )
    .await?;

    metrics.set_workspace_setup_p95_micros(12_500);
    metrics.set_ci_prune_ratio_ppm(750_000);
    metrics.set_forge_queue_depth(3);

    let metrics_resp = client
        .get(format!("{}/metrics", server.base_url()))
        .bearer_auth(&bearer)
        .send()
        .await?;
    assert_eq!(metrics_resp.status(), reqwest::StatusCode::OK);
    let content_type = metrics_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing content-type header")?;
    assert_eq!(content_type, "text/plain; version=0.0.4; charset=utf-8");

    let body = metrics_resp.text().await?;
    assert!(body.contains("# TYPE dvalin_cas_hits_total counter"));
    assert!(body.contains("dvalin_cas_hits_total 3\n"));
    assert!(body.contains("dvalin_cas_misses_total 2\n"));
    assert!(body.contains("dvalin_cas_hit_ratio 0.600000\n"));
    assert!(body.contains("dvalin_http_requests_total 11\n"));
    assert!(body.contains("dvalin_vcs_commits_total 2\n"));
    assert!(body.contains("dvalin_vcs_lands_total 1\n"));
    assert!(body.contains("dvalin_vcs_conflicts_total 2\n"));
    assert!(body.contains("dvalin_workspace_setup_p95_ms 12.500\n"));
    assert!(body.contains("dvalin_ci_prune_ratio 0.750000\n"));
    assert!(body.contains("dvalin_forge_queue_depth 3\n"));

    // Protected `/metrics` must reject unauthenticated callers (`401`) and plain `Read` tokens (`403`).
    let unauth_metrics = client
        .get(format!("{}/metrics", server.base_url()))
        .send()
        .await?;
    assert_eq!(unauth_metrics.status(), reqwest::StatusCode::UNAUTHORIZED);

    let forbidden_metrics = client
        .get(format!("{}/metrics", server.base_url()))
        .bearer_auth(&read_only_bearer)
        .send()
        .await?;
    assert_eq!(forbidden_metrics.status(), reqwest::StatusCode::FORBIDDEN);

    server.shutdown().await?;
    Ok(())
}

struct OnlineGcFixture {
    orphan_blob: BlobId,
    orphan_tree: TreeId,
    c1_blob: BlobId,
    c1_tree: TreeId,
    c2_blob: BlobId,
    c2_tree: TreeId,
    lease_blob: BlobId,
    lease_tree: TreeId,
    recent_wal_blob: BlobId,
    ac_stdout: BlobId,
    ac_stderr: BlobId,
    ac_out_blob: BlobId,
    ac_tree: TreeId,
    stale_blob: BlobId,
}

async fn seed_action_cache_entry(
    cas: &LocalNvmeCas,
    cache_dir: &std::path::Path,
) -> Result<(BlobId, BlobId, BlobId, TreeId, Vec<TreeId>), Box<dyn Error>> {
    let ac_stdout = cas.put_blob(b"ac-stdout-bytes").await?;
    let ac_stderr = cas.put_blob(b"ac-stderr-bytes").await?;
    let ac_out_blob = cas.put_blob(b"ac-output-artifact").await?;
    let ac_tree_snap = build_and_persist_snapshot(
        cas,
        &[("target/out.bin", FileMode::Regular, b"ac-output-artifact")],
    )
    .await?;
    let ac_index_dir = cache_dir.join("actions/aa/bb");
    fs::create_dir_all(&ac_index_dir)?;
    let ac_key = "a".repeat(64);
    let ac_json = json!({
        "key": ac_key,
        "exit_code": 0,
        "stdout_blob": ac_stdout,
        "stderr_blob": ac_stderr,
        "artifact_tree": ac_tree_snap.root,
        "outputs": [
            {
                "path": "target/out.bin",
                "blob": ac_out_blob,
                "size": 18,
                "mode": "regular"
            }
        ],
        "duration_ms": 12,
        "created_at_ms": 1_700_000_000_000_u64
    });
    fs::write(
        ac_index_dir.join(format!("{ac_key}.json")),
        serde_json::to_vec_pretty(&ac_json)?,
    )?;
    let extra_trees: Vec<TreeId> = ac_tree_snap.trees.keys().copied().collect();
    Ok((
        ac_stdout,
        ac_stderr,
        ac_out_blob,
        ac_tree_snap.root,
        extra_trees,
    ))
}

fn backdate_all(cas: &LocalNvmeCas, objects: &[ObjectId]) -> Result<(), Box<dyn Error>> {
    let old = Duration::from_secs(7200);
    for id in objects {
        backdate_object(cas, id, old)?;
    }
    Ok(())
}

async fn seed_lease_and_recent_wal(
    cas: &LocalNvmeCas,
    store: &SqliteMetadataStore,
    repo: &RepoId,
) -> Result<(BlobId, TreeId, BlobId, TreeId), Box<dyn Error>> {
    let (lease_cs, lease_blob, lease_tree) = store_single_file_commit(
        cas,
        store,
        repo,
        Vec::new(),
        "lease.txt",
        b"active-workspace-base",
        None,
        None,
    )
    .await?;
    store
        .upsert_workspace_lease(&WorkspaceLease {
            workspace_id: WorkspaceId::parse("ws-active-1")?,
            repo: repo.clone(),
            owner: ActorId::parse("agent:ws")?,
            base_changeset: lease_cs,
            sparse_prefixes: Vec::new(),
            root_path: "/tmp/ws-active-1".to_owned(),
            created_at_ms: 1_700_000_000_000,
            last_seen_ms: 1_700_000_000_000,
        })
        .await?;
    let (_recent_cs, recent_wal_blob, recent_wal_tree) = store_single_file_commit(
        cas,
        store,
        repo,
        Vec::new(),
        "recent.txt",
        b"recent-wal-unlanded",
        None,
        None,
    )
    .await?;
    Ok((lease_blob, lease_tree, recent_wal_blob, recent_wal_tree))
}

async fn seed_online_gc_fixture(
    cas: &LocalNvmeCas,
    store: &SqliteMetadataStore,
    cache_dir: &std::path::Path,
) -> Result<OnlineGcFixture, Box<dyn Error>> {
    let repo = RepoId::parse("dvalin-gc")?;
    let main_ref = RefName::parse("refs/heads/main")?;

    let (_orphan_cs, orphan_blob, orphan_tree) = store_single_file_commit(
        cas,
        store,
        &repo,
        Vec::new(),
        "abandoned.txt",
        b"abandoned-commit-blob",
        None,
        None,
    )
    .await?;
    let (c1_id, c1_blob, c1_tree) = store_single_file_commit(
        cas,
        store,
        &repo,
        Vec::new(),
        "base.txt",
        b"base-ancestor-content",
        Some(main_ref.clone()),
        None,
    )
    .await?;
    let (c2_id, c2_blob, c2_tree) = store_single_file_commit(
        cas,
        store,
        &repo,
        vec![c1_id],
        "head.txt",
        b"active-head-content",
        Some(main_ref),
        Some(c1_id),
    )
    .await?;
    let (lease_blob, lease_tree, recent_wal_blob, recent_wal_tree) =
        seed_lease_and_recent_wal(cas, store, &repo).await?;

    record_audit_event(
        store,
        Some(&repo),
        &ActorId::parse("agent:gc-seeder")?,
        "vcs.commit",
        json!({ "changeset": c2_id }),
    )
    .await?;

    let (ac_stdout, ac_stderr, ac_out_blob, ac_tree, ac_trees) =
        seed_action_cache_entry(cas, cache_dir).await?;
    let stale_blob = cas.put_blob(b"totally-unreferenced-stale").await?;
    let mut to_backdate = vec![
        ObjectId::Blob(orphan_blob),
        ObjectId::Tree(orphan_tree),
        ObjectId::Blob(c1_blob),
        ObjectId::Tree(c1_tree),
        ObjectId::Blob(c2_blob),
        ObjectId::Tree(c2_tree),
        ObjectId::Blob(lease_blob),
        ObjectId::Tree(lease_tree),
        ObjectId::Blob(recent_wal_blob),
        ObjectId::Tree(recent_wal_tree),
        ObjectId::Blob(ac_stdout),
        ObjectId::Blob(ac_stderr),
        ObjectId::Blob(ac_out_blob),
        ObjectId::Blob(stale_blob),
    ];
    to_backdate.extend(ac_trees.into_iter().map(ObjectId::Tree));
    backdate_all(cas, &to_backdate)?;

    Ok(OnlineGcFixture {
        orphan_blob,
        orphan_tree,
        c1_blob,
        c1_tree,
        c2_blob,
        c2_tree,
        lease_blob,
        lease_tree,
        recent_wal_blob,
        ac_stdout,
        ac_stderr,
        ac_out_blob,
        ac_tree,
        stale_blob,
    })
}

#[tokio::test]
async fn online_gc_preserves_refs_wal_leases_and_action_cache_while_reclaiming_stale() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path().join("cas")))?;
    let store =
        SqliteMetadataStore::open(SqliteStoreConfig::new(dir.path().join("meta.db"))).await?;
    let cache_dir = dir.path().join("cache");
    let fx = seed_online_gc_fixture(&cas, &store, &cache_dir).await?;

    let policy = GcPolicyConfig::new(2, Duration::from_secs(3600), false, Some(cache_dir));

    let trait_roots = collect_reachable_roots(&store, &policy).await?;
    assert!(trait_roots.root_trees.contains(&fx.c1_tree));
    assert!(trait_roots.root_trees.contains(&fx.c2_tree));
    assert!(trait_roots.root_trees.contains(&fx.lease_tree));
    assert!(trait_roots.root_trees.contains(&fx.ac_tree));
    assert!(
        trait_roots
            .pinned_objects
            .contains(&ObjectId::Blob(fx.ac_stdout))
    );
    assert!(
        trait_roots
            .pinned_objects
            .contains(&ObjectId::Blob(fx.ac_stderr))
    );
    assert!(
        trait_roots
            .pinned_objects
            .contains(&ObjectId::Blob(fx.ac_out_blob))
    );

    let dry_policy = GcPolicyConfig {
        dry_run: true,
        ..policy.clone()
    };
    let dry_report = run_online_gc(&cas, &store, &[], &dry_policy).await?;
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.deleted_objects, 3);
    assert!(cas.shard_path(&ObjectId::Blob(fx.stale_blob)).is_file());
    assert!(cas.shard_path(&ObjectId::Blob(fx.orphan_blob)).is_file());

    let live_report = run_online_gc(&cas, &store, &[], &policy).await?;
    assert!(!live_report.dry_run);
    assert_eq!(live_report.deleted_objects, 3);

    // Partial-repo destructive GC against the global shared CAS must be rejected, while dry-run is allowed.
    let partial_repos = [RepoId::parse("dvalin-gc")?];
    let partial_dry = run_online_gc(&cas, &store, &partial_repos, &dry_policy).await?;
    assert!(partial_dry.dry_run);
    assert!(matches!(
        run_online_gc(&cas, &store, &partial_repos, &policy).await,
        Err(dvalin_server::ServerError::InvalidRequest(_))
    ));
    assert!(!cas.has_blob(&fx.stale_blob).await?);
    assert!(!cas.has_blob(&fx.orphan_blob).await?);
    assert!(!cas.has_object(&ObjectId::Tree(fx.orphan_tree)).await?);

    for keep in [
        fx.c1_blob,
        fx.c2_blob,
        fx.lease_blob,
        fx.recent_wal_blob,
        fx.ac_stdout,
        fx.ac_stderr,
        fx.ac_out_blob,
    ] {
        assert!(cas.has_blob(&keep).await?);
    }
    assert!(cas.has_object(&ObjectId::Tree(fx.ac_tree)).await?);

    Ok(())
}

#[tokio::test]
async fn dvalind_cli_backup_restore_and_gc_subcommands_execute_cleanly() -> TestResult {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("state");
    let cas = LocalNvmeCas::new(LocalCasConfig::new(data_dir.join("cas")))?;
    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(data_dir.join("meta.db"))).await?;
    let repo = RepoId::parse("dvalin-cli-ops")?;
    let main_ref = RefName::parse("refs/heads/main")?;

    let (_cs, live_blob, _tree) = store_single_file_commit(
        &cas,
        &store,
        &repo,
        Vec::new(),
        "lib.rs",
        b"pub fn ok() {}\n",
        Some(main_ref.clone()),
        None,
    )
    .await?;
    let stale_blob = cas.put_blob(b"cli-stale-blob").await?;
    backdate_object(&cas, &ObjectId::Blob(stale_blob), Duration::from_secs(7200))?;
    drop(store);
    drop(cas);

    let bin = env!("CARGO_BIN_EXE_dvalind");
    let backup_file = dir.path().join("backups/meta.db");

    let backup_out = Command::new(bin)
        .args(["backup", "--data-dir"])
        .arg(&data_dir)
        .arg("--out")
        .arg(&backup_file)
        .arg("--json")
        .output()?;
    assert!(
        backup_out.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&backup_out.stderr)
    );
    let backup_report: BackupReport = serde_json::from_slice(&backup_out.stdout)?;
    assert!(backup_report.integrity_ok);

    fs::write(data_dir.join("meta.db"), b"corrupt")?;
    let restore_out = Command::new(bin)
        .args(["restore", "--backup"])
        .arg(&backup_file)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--json")
        .output()?;
    assert!(
        restore_out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    let restore_report: RestoreReport = serde_json::from_slice(&restore_out.stdout)?;
    assert!(restore_report.integrity_ok);

    let gc_dry = Command::new(bin)
        .args(["gc", "--data-dir"])
        .arg(&data_dir)
        .args([
            "--min-age-secs",
            "3600",
            "--wal-window",
            "4",
            "--dry-run",
            "--json",
        ])
        .output()?;
    assert!(gc_dry.status.success());
    let dry_report: GcReport = serde_json::from_slice(&gc_dry.stdout)?;
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.deleted_objects, 1);

    let gc_live = Command::new(bin)
        .args(["gc", "--data-dir"])
        .arg(&data_dir)
        .args(["--min-age-secs", "3600", "--wal-window", "4", "--json"])
        .output()?;
    assert!(gc_live.status.success());
    let live_report: GcReport = serde_json::from_slice(&gc_live.stdout)?;
    assert!(!live_report.dry_run);
    assert_eq!(live_report.deleted_objects, 1);

    let cas_after = LocalNvmeCas::new(LocalCasConfig::new(data_dir.join("cas")))?;
    assert!(cas_after.has_blob(&live_blob).await?);
    assert!(!cas_after.has_blob(&stale_blob).await?);
    let reopened =
        SqliteMetadataStore::open(SqliteStoreConfig::new(data_dir.join("meta.db"))).await?;
    assert!(reopened.get_ref(&repo, &main_ref).await?.is_some());
    let audits = reopened.list_audit_events(None, None, 100).await?;
    let actions: BTreeSet<&str> = audits.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains("cli.restore"));
    assert!(actions.contains("cli.gc"));

    Ok(())
}
