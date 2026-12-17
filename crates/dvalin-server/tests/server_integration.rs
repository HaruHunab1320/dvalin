//! End-to-end integration tests for `dvalin-server` (`M2-A1` + `M2-A2`):
//! - `HTTP/2` over `rustls` TLS and plain HTTP loopback
//! - `Ed25519` authentication & capability scope enforcement (`401`/`403`) + `SQLite` `audit_log`
//! - `CAS` batch negotiation (`has-many`), verified upload (`put-batch`), and download (`get-batch`)
//! - Server-side `commit`, `merge` (auto LCA), `rebase`, optimistic concurrent `land`, and conflicts
//! - All 6 checkout-free query endpoints (`read`, `tree`, `diff`, `history`, `blame`, `affected`)

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use dvalin_cas::{DEFAULT_CHUNK_SIZE, LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CapabilityScope, ChangesetId, DeltaKind, EntryKind, FileMode,
    LeafEntry, LeafKind, MerkleTreeSnapshot, MetadataStore, ObjectId, PathDelta, Permission,
    RefName, RefRecord, RepoId, StoredChangeset, Tree, TreeEntry, TreeId, build_merkle_tree,
};
use dvalin_proto::v1::{
    AffectedPathsRequest, AffectedPathsResponse, ApiError, ApiErrorCode, BlamePathRequest,
    BlamePathResponse, CasStreamFrame, CommitRequest, CommitResponse, DiffChangesetsRequest,
    DiffChangesetsResponse, GetBatchRequest, HasManyRequest, HasManyResponse, LandRequest,
    LandResponse, ListTreeRequest, ListTreeResponse, LogHistoryRequest, LogHistoryResponse,
    MergeRequest, MergeResponse, ObjectEncoding, PathConflictKind, PutBatchResponse,
    ReadFileRequest, ReadFileResponse, RebaseRequest,
};
use dvalin_server::{
    AuthVerifier, Ed25519Keypair, ServerHandle, ServerState, current_epoch_ms, encode_bearer_token,
    ensure_rustls_provider, generate_keypair, generate_self_signed_tls, load_rustls_server_config,
    mint_scoped_token,
};
use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn Error>>;

struct TestHarness {
    _dir: tempfile::TempDir,
    store: Arc<SqliteMetadataStore>,
    issuer: Ed25519Keypair,
    repo: RepoId,
    server: ServerHandle,
    client: reqwest::Client,
}

impl TestHarness {
    async fn new(use_tls: bool) -> Result<Self, Box<dyn Error>> {
        ensure_rustls_provider();
        let dir = tempfile::tempdir()?;
        let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
            dir.path().join("cas"),
        ))?);
        let store = Arc::new(
            SqliteMetadataStore::open(SqliteStoreConfig::new(dir.path().join("meta.db"))).await?,
        );
        let issuer = generate_keypair();
        let auth = Arc::new(AuthVerifier::new().with_issuer(issuer.public_key()));
        let state = ServerState::new(Arc::clone(&cas) as _, Arc::clone(&store) as _, auth);

        let (tls_cfg, client) = if use_tls {
            let bundle =
                generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
            let tls =
                load_rustls_server_config(bundle.cert_pem.as_bytes(), bundle.key_pem.as_bytes())?;
            let cert = reqwest::Certificate::from_pem(bundle.cert_pem.as_bytes())?;
            let client = reqwest::Client::builder()
                .no_proxy()
                .use_rustls_tls()
                .add_root_certificate(cert)
                .build()?;
            (Some(tls), client)
        } else {
            let client = reqwest::Client::builder()
                .no_proxy()
                .http2_prior_knowledge()
                .build()?;
            (None, client)
        };

        let server = ServerHandle::spawn_test_server(tls_cfg, state).await?;
        Ok(Self {
            _dir: dir,
            store,
            issuer,
            repo: RepoId::parse("dvalin")?,
            server,
            client,
        })
    }

    fn mint_bearer(
        &self,
        subject: &str,
        repo: &RepoId,
        prefixes: Vec<CanonicalPath>,
        permissions: BTreeSet<Permission>,
        ttl_ms: i64,
    ) -> Result<String, Box<dyn Error>> {
        let subject_kp = generate_keypair();
        let now = current_epoch_ms();
        let token = mint_scoped_token(
            &self.issuer,
            ActorId::parse("authority:test")?,
            ActorId::parse(subject)?,
            subject_kp.public_key(),
            CapabilityScope::new(repo.clone(), prefixes, permissions),
            now,
            now + ttl_ms,
        )?;
        Ok(encode_bearer_token(&token)?)
    }

    fn full_access_bearer(&self, subject: &str) -> Result<String, Box<dyn Error>> {
        self.mint_bearer(
            subject,
            &self.repo,
            Vec::new(),
            BTreeSet::from([
                Permission::Read,
                Permission::Write,
                Permission::Land,
                Permission::Worker,
            ]),
            300_000,
        )
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        bearer: &str,
        body: &Req,
    ) -> Result<(reqwest::StatusCode, Resp), Box<dyn Error>> {
        let resp = self
            .client
            .post(format!("{}{path}", self.server.base_url()))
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

    async fn get_json<Resp: DeserializeOwned>(
        &self,
        path: &str,
        bearer: &str,
    ) -> Result<(reqwest::StatusCode, Resp), Box<dyn Error>> {
        let resp = self
            .client
            .get(format!("{}{path}", self.server.base_url()))
            .bearer_auth(bearer)
            .send()
            .await?;
        let status = resp.status();
        let raw = resp.bytes().await?;
        let parsed: Resp = serde_json::from_slice(&raw)?;
        Ok((status, parsed))
    }
}

struct CommitSpec<'a> {
    parents: Vec<ChangesetId>,
    files: &'a [(&'a str, FileMode, &'a [u8])],
    deltas: Vec<(&'a str, DeltaKind)>,
    author: &'a str,
    message: &'a str,
    update_ref: Option<&'a str>,
    expected_ref_target: Option<ChangesetId>,
}

async fn upload_snapshot_via_http(
    harness: &TestHarness,
    bearer: &str,
    files: &[(&str, FileMode, &[u8])],
) -> Result<MerkleTreeSnapshot, Box<dyn Error>> {
    let mut leaves = Vec::with_capacity(files.len());
    let mut blob_bytes = std::collections::BTreeMap::new();
    for &(raw_path, mode, bytes) in files {
        let path = CanonicalPath::parse(raw_path)?;
        let blob_id = BlobId::hash_bytes(bytes);
        blob_bytes.insert(blob_id, bytes);
        let kind = match mode {
            FileMode::Symlink => LeafKind::Symlink { target: blob_id },
            FileMode::Regular | FileMode::Executable => LeafKind::Blob {
                id: blob_id,
                size: u64::try_from(bytes.len())?,
            },
            FileMode::Directory => return Err("directory mode invalid for leaf".into()),
        };
        leaves.push(LeafEntry::new(path, mode, kind)?);
    }
    let snap = build_merkle_tree(leaves)?;

    let mut frames = Vec::new();
    let mut count = 0_u64;
    for (blob_id, bytes) in blob_bytes {
        let obj_id = ObjectId::Blob(blob_id);
        frames.push(CasStreamFrame::Header {
            id: obj_id,
            uncompressed_size: u64::try_from(bytes.len())?,
            encoding: ObjectEncoding::Raw,
        });
        for (idx, chunk) in bytes.chunks(32 * 1024).enumerate() {
            frames.push(CasStreamFrame::Chunk {
                id: obj_id,
                chunk_index: u32::try_from(idx)?,
                data: chunk.to_vec(),
            });
        }
        frames.push(CasStreamFrame::EndOfObject { id: obj_id });
        count = count.saturating_add(1);
    }
    for (tree_id, tree) in &snap.trees {
        let bytes = tree.canonical_bytes()?;
        let obj_id = ObjectId::Tree(*tree_id);
        frames.push(CasStreamFrame::Header {
            id: obj_id,
            uncompressed_size: u64::try_from(bytes.len())?,
            encoding: ObjectEncoding::Raw,
        });
        for (idx, chunk) in bytes.chunks(32 * 1024).enumerate() {
            frames.push(CasStreamFrame::Chunk {
                id: obj_id,
                chunk_index: u32::try_from(idx)?,
                data: chunk.to_vec(),
            });
        }
        frames.push(CasStreamFrame::EndOfObject { id: obj_id });
        count = count.saturating_add(1);
    }
    frames.push(CasStreamFrame::Done {
        object_count: count,
    });

    let (put_status, _): (_, PutBatchResponse) = harness
        .post_json("/v1/cas/put-batch", bearer, &frames)
        .await?;
    assert_eq!(put_status, reqwest::StatusCode::OK);
    Ok(snap)
}

async fn seed_commit(
    harness: &TestHarness,
    bearer: &str,
    spec: CommitSpec<'_>,
) -> Result<CommitResponse, Box<dyn Error>> {
    let snap = upload_snapshot_via_http(harness, bearer, spec.files).await?;
    let deltas = spec
        .deltas
        .into_iter()
        .map(|(p, kind)| {
            Ok(PathDelta {
                path: CanonicalPath::parse(p)?,
                kind,
            })
        })
        .collect::<Result<Vec<_>, dvalin_core::DvalinError>>()?;
    let update_ref = spec.update_ref.map(RefName::parse).transpose()?;
    let req = CommitRequest {
        repo: harness.repo.clone(),
        parents: spec.parents,
        tree: snap.root,
        author: ActorId::parse(spec.author)?,
        message: spec.message.to_owned(),
        deltas,
        update_ref,
        expected_ref_target: spec.expected_ref_target,
    };
    let (status, resp): (_, CommitResponse) =
        harness.post_json("/v1/vcs/commit", bearer, &req).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    Ok(resp)
}

fn build_cas_upload_frames(
    obj_large: ObjectId,
    large_blob: &[u8],
    obj_empty: ObjectId,
    obj_tree: ObjectId,
    tree_bytes: &[u8],
) -> Result<Vec<CasStreamFrame>, Box<dyn Error>> {
    let mut frames = Vec::new();
    frames.push(CasStreamFrame::Header {
        id: obj_large,
        uncompressed_size: u64::try_from(large_blob.len())?,
        encoding: ObjectEncoding::Raw,
    });
    for (idx, chunk) in large_blob.chunks(32 * 1024).enumerate() {
        frames.push(CasStreamFrame::Chunk {
            id: obj_large,
            chunk_index: u32::try_from(idx)?,
            data: chunk.to_vec(),
        });
    }
    frames.push(CasStreamFrame::EndOfObject { id: obj_large });

    frames.push(CasStreamFrame::Header {
        id: obj_empty,
        uncompressed_size: 0,
        encoding: ObjectEncoding::Raw,
    });
    frames.push(CasStreamFrame::EndOfObject { id: obj_empty });

    frames.push(CasStreamFrame::Header {
        id: obj_tree,
        uncompressed_size: u64::try_from(tree_bytes.len())?,
        encoding: ObjectEncoding::Raw,
    });
    frames.push(CasStreamFrame::Chunk {
        id: obj_tree,
        chunk_index: 0,
        data: tree_bytes.to_vec(),
    });
    frames.push(CasStreamFrame::EndOfObject { id: obj_tree });
    frames.push(CasStreamFrame::Done { object_count: 3 });
    Ok(frames)
}

fn reassemble_stream_frames(
    frames: Vec<CasStreamFrame>,
    expected_objects: u64,
) -> BTreeMap<ObjectId, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut active_id: Option<ObjectId> = None;
    let mut active_buf = Vec::new();
    for frame in frames {
        match frame {
            CasStreamFrame::Header { id, encoding, .. } => {
                assert_eq!(encoding, ObjectEncoding::Raw);
                active_id = Some(id);
                active_buf.clear();
            }
            CasStreamFrame::Chunk { data, .. } => active_buf.extend_from_slice(&data),
            CasStreamFrame::EndOfObject { id } => {
                assert_eq!(active_id.take(), Some(id));
                out.insert(id, std::mem::take(&mut active_buf));
            }
            CasStreamFrame::Done { object_count } => assert_eq!(object_count, expected_objects),
        }
    }
    out
}

#[tokio::test]
async fn tls_http2_and_plain_http_loopback_health_and_cas_round_trip() -> TestResult {
    for use_tls in [true, false] {
        let harness = TestHarness::new(use_tls).await?;
        let bearer = harness.full_access_bearer("agent:cas-client")?;

        let health = harness
            .client
            .get(format!("{}/v1/health", harness.server.base_url()))
            .send()
            .await?;
        assert_eq!(health.status(), reqwest::StatusCode::OK);
        assert_eq!(health.version(), reqwest::Version::HTTP_2);

        let large_blob: Vec<u8> = (0..(DEFAULT_CHUNK_SIZE + 1234))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let large_id = BlobId::hash_bytes(&large_blob);
        let empty_id = BlobId::hash_bytes(&[]);

        let mut tree = Tree::new();
        tree.insert(TreeEntry::new(
            "large.bin",
            EntryKind::Blob {
                id: large_id,
                size: u64::try_from(large_blob.len())?,
            },
            FileMode::Regular,
        )?)?;
        tree.insert(TreeEntry::new(
            "empty.txt",
            EntryKind::Blob {
                id: empty_id,
                size: 0,
            },
            FileMode::Regular,
        )?)?;
        let tree_bytes = tree.canonical_bytes()?;
        let tree_id = TreeId::hash_canonical(&tree_bytes);

        let obj_large = ObjectId::Blob(large_id);
        let obj_empty = ObjectId::Blob(empty_id);
        let obj_tree = ObjectId::Tree(tree_id);

        let (status, has_before): (_, HasManyResponse) = harness
            .post_json(
                "/v1/cas/has-many",
                &bearer,
                &HasManyRequest {
                    repo: harness.repo.clone(),
                    ids: vec![obj_large, obj_empty, obj_tree],
                },
            )
            .await?;
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(has_before.present, Vec::new());
        assert_eq!(has_before.missing, vec![obj_large, obj_empty, obj_tree]);

        let frames =
            build_cas_upload_frames(obj_large, &large_blob, obj_empty, obj_tree, &tree_bytes)?;
        let (put_status, put_resp): (_, PutBatchResponse) = harness
            .post_json("/v1/cas/put-batch", &bearer, &frames)
            .await?;
        assert_eq!(put_status, reqwest::StatusCode::OK);
        assert_eq!(put_resp.stored, vec![obj_large, obj_empty, obj_tree]);
        assert_eq!(put_resp.deduplicated, Vec::new());

        let (dup_status, dup_resp): (_, PutBatchResponse) = harness
            .post_json("/v1/cas/put-batch", &bearer, &frames)
            .await?;
        assert_eq!(dup_status, reqwest::StatusCode::OK);
        assert_eq!(dup_resp.stored, Vec::new());
        assert_eq!(dup_resp.deduplicated, vec![obj_large, obj_empty, obj_tree]);

        let (get_status, out_frames): (_, Vec<CasStreamFrame>) = harness
            .post_json(
                "/v1/cas/get-batch",
                &bearer,
                &GetBatchRequest {
                    repo: harness.repo.clone(),
                    ids: vec![obj_large, obj_tree],
                    preferred_encoding: ObjectEncoding::Zstd,
                },
            )
            .await?;
        assert_eq!(get_status, reqwest::StatusCode::OK);
        let reconstructed = reassemble_stream_frames(out_frames, 2);
        assert_eq!(reconstructed.get(&obj_large), Some(&large_blob));
        assert_eq!(reconstructed.get(&obj_tree), Some(&tree_bytes));

        harness.server.shutdown().await?;
    }
    Ok(())
}

async fn assert_unauthenticated_rejections(
    harness: &TestHarness,
    now: i64,
) -> Result<(), Box<dyn Error>> {
    let no_auth = harness
        .client
        .get(format!(
            "{}/v1/refs/{}",
            harness.server.base_url(),
            harness.repo
        ))
        .send()
        .await?;
    assert_eq!(no_auth.status(), reqwest::StatusCode::UNAUTHORIZED);
    let no_auth_err: ApiError = serde_json::from_slice(&no_auth.bytes().await?)?;
    assert_eq!(no_auth_err.code, ApiErrorCode::Unauthenticated);

    let rogue_issuer = generate_keypair();
    let subj_kp = generate_keypair();
    let forged_tok = mint_scoped_token(
        &rogue_issuer,
        ActorId::parse("authority:rogue")?,
        ActorId::parse("agent:attacker")?,
        subj_kp.public_key(),
        CapabilityScope::new(
            harness.repo.clone(),
            Vec::new(),
            BTreeSet::from([Permission::Admin]),
        ),
        now,
        now + 60_000,
    )?;
    let (forged_status, forged_err): (_, ApiError) = harness
        .get_json(
            &format!("/v1/refs/{}", harness.repo),
            &encode_bearer_token(&forged_tok)?,
        )
        .await?;
    assert_eq!(forged_status, reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(forged_err.code, ApiErrorCode::Unauthenticated);

    let expired_tok = mint_scoped_token(
        &harness.issuer,
        ActorId::parse("authority:test")?,
        ActorId::parse("agent:expired")?,
        subj_kp.public_key(),
        CapabilityScope::new(
            harness.repo.clone(),
            Vec::new(),
            BTreeSet::from([Permission::Read]),
        ),
        now - 10_000,
        now - 1,
    )?;
    let (exp_status, exp_err): (_, ApiError) = harness
        .get_json(
            &format!("/v1/refs/{}", harness.repo),
            &encode_bearer_token(&expired_tok)?,
        )
        .await?;
    assert_eq!(exp_status, reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(exp_err.code, ApiErrorCode::Unauthenticated);
    Ok(())
}

async fn assert_forbidden_rejections(
    harness: &TestHarness,
    root_cs: ChangesetId,
) -> Result<(), Box<dyn Error>> {
    let other_repo = RepoId::parse("other-repo")?;
    let other_repo_bearer = harness.mint_bearer(
        "agent:wrong-repo",
        &other_repo,
        Vec::new(),
        BTreeSet::from([Permission::Read, Permission::Write, Permission::Land]),
        60_000,
    )?;
    let (wrong_repo_status, wrong_repo_err): (_, ApiError) = harness
        .get_json(&format!("/v1/refs/{}", harness.repo), &other_repo_bearer)
        .await?;
    assert_eq!(wrong_repo_status, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(wrong_repo_err.code, ApiErrorCode::PermissionDenied);

    let scoped_bearer = harness.mint_bearer(
        "agent:lane-a-scoped",
        &harness.repo,
        vec![CanonicalPath::parse("crates/dvalin-server")?],
        BTreeSet::from([Permission::Read, Permission::Write]),
        60_000,
    )?;
    let (allowed_status, _): (_, ReadFileResponse) = harness
        .post_json(
            "/v1/query/read",
            &scoped_bearer,
            &ReadFileRequest {
                repo: harness.repo.clone(),
                changeset: root_cs,
                path: CanonicalPath::parse("crates/dvalin-server/src/lib.rs")?,
                offset: None,
                limit_bytes: None,
            },
        )
        .await?;
    assert_eq!(allowed_status, reqwest::StatusCode::OK);

    let (escape_status, escape_err): (_, ApiError) = harness
        .post_json(
            "/v1/query/read",
            &scoped_bearer,
            &ReadFileRequest {
                repo: harness.repo.clone(),
                changeset: root_cs,
                path: CanonicalPath::parse("crates/dvalin-core/src/lib.rs")?,
                offset: None,
                limit_bytes: None,
            },
        )
        .await?;
    assert_eq!(escape_status, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(escape_err.code, ApiErrorCode::PermissionDenied);

    let read_only_bearer = harness.mint_bearer(
        "agent:reader",
        &harness.repo,
        Vec::new(),
        BTreeSet::from([Permission::Read]),
        60_000,
    )?;
    let (perm_status, perm_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/land",
            &read_only_bearer,
            &LandRequest {
                repo: harness.repo.clone(),
                changeset: root_cs,
                target_ref: RefName::parse("refs/heads/main")?,
                author: ActorId::parse("agent:reader")?,
                expected_head: None,
            },
        )
        .await?;
    assert_eq!(perm_status, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(perm_err.code, ApiErrorCode::PermissionDenied);
    Ok(())
}

#[tokio::test]
async fn security_rejects_forged_expired_wrong_repo_prefix_escape_and_audits() -> TestResult {
    let harness = TestHarness::new(true).await?;
    let admin_bearer = harness.full_access_bearer("agent:admin-seed")?;

    let root = seed_commit(
        &harness,
        &admin_bearer,
        CommitSpec {
            parents: Vec::new(),
            files: &[
                (
                    "crates/dvalin-server/src/lib.rs",
                    FileMode::Regular,
                    b"server",
                ),
                (
                    "crates/dvalin-core/src/lib.rs",
                    FileMode::Regular,
                    b"secret-core",
                ),
            ],
            deltas: vec![
                ("crates/dvalin-server/src/lib.rs", DeltaKind::Added),
                ("crates/dvalin-core/src/lib.rs", DeltaKind::Added),
            ],
            author: "agent:admin-seed",
            message: "seed",
            update_ref: Some("refs/heads/main"),
            expected_ref_target: None,
        },
    )
    .await?;

    assert_unauthenticated_rejections(&harness, current_epoch_ms()).await?;
    assert_forbidden_rejections(&harness, root.changeset.id).await?;

    let bad_json_resp = harness
        .client
        .post(format!("{}/v1/query/read", harness.server.base_url()))
        .bearer_auth(&admin_bearer)
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"repo":"{}","changeset":"{}","path":"../etc/passwd","offset":null,"limit_bytes":null}}"#,
            harness.repo, root.changeset.id
        ))
        .send()
        .await?;
    assert_eq!(bad_json_resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let bad_json_err: ApiError = serde_json::from_slice(&bad_json_resp.bytes().await?)?;
    assert_eq!(bad_json_err.code, ApiErrorCode::InvalidRequest);

    let all_audits = harness.store.list_audit_events(None, None, 100).await?;
    let unauth_count = all_audits
        .iter()
        .filter(|e| e.action == "auth.unauthenticated")
        .count();
    let denied_actors: BTreeSet<&str> = all_audits
        .iter()
        .filter(|e| e.action == "auth.denied")
        .map(|e| e.actor.as_str())
        .collect();
    assert!(
        unauth_count >= 3,
        "expected >= 3 unauthenticated audit events"
    );
    assert!(denied_actors.contains("agent:wrong-repo"));
    assert!(denied_actors.contains("agent:lane-a-scoped"));
    assert!(denied_actors.contains("agent:reader"));

    harness.server.shutdown().await?;
    Ok(())
}

async fn run_concurrent_lands(
    harness: &TestHarness,
    bearer: &str,
    main_ref: &RefName,
    candidate_ids: Vec<ChangesetId>,
) -> Result<(), Box<dyn Error>> {
    let expected = candidate_ids.len();
    let mut tasks = JoinSet::new();
    for cs_id in candidate_ids {
        let client = harness.client.clone();
        let url = format!("{}/v1/vcs/land", harness.server.base_url());
        let bearer = bearer.to_owned();
        let repo = harness.repo.clone();
        let target_ref = main_ref.clone();
        tasks.spawn(async move {
            let req = LandRequest {
                repo,
                changeset: cs_id,
                target_ref,
                author: ActorId::parse("agent:lander")?,
                expected_head: None,
            };
            let resp = client
                .post(url)
                .bearer_auth(bearer)
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&req)?)
                .send()
                .await?;
            let status = resp.status();
            let parsed: LandResponse = serde_json::from_slice(&resp.bytes().await?)?;
            Ok::<_, Box<dyn Error + Send + Sync>>((status, parsed))
        });
    }

    let mut versions = BTreeSet::new();
    while let Some(joined) = tasks.join_next().await {
        let (status, outcome) =
            joined?.map_err(|err| format!("concurrent land task failed: {err}"))?;
        assert_eq!(status, reqwest::StatusCode::OK);
        match outcome {
            LandResponse::Landed { ref_version, .. } => {
                versions.insert(ref_version);
            }
            LandResponse::Conflicts { conflicts, .. } => {
                return Err(format!("unexpected land conflicts: {conflicts:?}").into());
            }
        }
    }
    assert_eq!(versions.len(), expected);
    Ok(())
}

async fn setup_concurrent_land_candidates(
    harness: &TestHarness,
    bearer: &str,
    root_id: ChangesetId,
    base_shared: &[u8],
) -> Result<(ChangesetId, Vec<ChangesetId>), Box<dyn Error>> {
    let c1 = seed_commit(
        harness,
        bearer,
        CommitSpec {
            parents: vec![root_id],
            files: &[
                (
                    "shared.txt",
                    FileMode::Regular,
                    b"header\nline-a-by-1\nmid-1\nmid-2\nmid-3\nline-z\nfooter\n",
                ),
                ("dir1/file_1.txt", FileMode::Regular, b"one\n"),
            ],
            deltas: vec![
                ("dir1/file_1.txt", DeltaKind::Added),
                ("shared.txt", DeltaKind::Modified),
            ],
            author: "agent:lander",
            message: "agent 1 edit",
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?;

    let c2 = seed_commit(
        harness,
        bearer,
        CommitSpec {
            parents: vec![root_id],
            files: &[
                (
                    "shared.txt",
                    FileMode::Regular,
                    b"header\nline-a\nmid-1\nmid-2\nmid-3\nline-z-by-2\nfooter\n",
                ),
                ("dir2/file_2.txt", FileMode::Regular, b"two\n"),
            ],
            deltas: vec![
                ("dir2/file_2.txt", DeltaKind::Added),
                ("shared.txt", DeltaKind::Modified),
            ],
            author: "agent:lander",
            message: "agent 2 edit",
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?;

    let mut candidate_ids = vec![c1.changeset.id, c2.changeset.id];
    for idx in 3..=5 {
        let fname = format!("extra/file_{idx}.txt");
        let content = format!("payload-{idx}\n");
        let c = seed_commit(
            harness,
            bearer,
            CommitSpec {
                parents: vec![root_id],
                files: &[
                    ("shared.txt", FileMode::Regular, base_shared),
                    (&fname, FileMode::Regular, content.as_bytes()),
                ],
                deltas: vec![(&fname, DeltaKind::Added)],
                author: "agent:lander",
                message: &format!("agent {idx} edit"),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
        candidate_ids.push(c.changeset.id);
    }

    Ok((c1.changeset.id, candidate_ids))
}

#[tokio::test]
async fn concurrent_non_overlapping_land_merges_cleanly_while_conflicts_report_hunks() -> TestResult
{
    let harness = TestHarness::new(true).await?;
    let bearer = harness.full_access_bearer("agent:lander")?;
    let main_ref = RefName::parse("refs/heads/main")?;

    let base_shared = b"header\nline-a\nmid-1\nmid-2\nmid-3\nline-z\nfooter\n";
    let root = seed_commit(
        &harness,
        &bearer,
        CommitSpec {
            parents: Vec::new(),
            files: &[("shared.txt", FileMode::Regular, base_shared)],
            deltas: vec![("shared.txt", DeltaKind::Added)],
            author: "agent:lander",
            message: "root",
            update_ref: Some("refs/heads/main"),
            expected_ref_target: None,
        },
    )
    .await?;

    let (c1_id, candidate_ids) =
        setup_concurrent_land_candidates(&harness, &bearer, root.changeset.id, base_shared).await?;

    run_concurrent_lands(&harness, &bearer, &main_ref, candidate_ids).await?;

    let (refs_status, refs): (_, Vec<RefRecord>) = harness
        .get_json(&format!("/v1/refs/{}", harness.repo), &bearer)
        .await?;
    assert_eq!(refs_status, reqwest::StatusCode::OK);
    let main_head = refs
        .iter()
        .find(|r| r.name == main_ref)
        .ok_or("missing refs/heads/main")?
        .target;

    let (_, merged_shared): (_, ReadFileResponse) = harness
        .post_json(
            "/v1/query/read",
            &bearer,
            &ReadFileRequest {
                repo: harness.repo.clone(),
                changeset: main_head,
                path: CanonicalPath::parse("shared.txt")?,
                offset: None,
                limit_bytes: None,
            },
        )
        .await?;
    assert_eq!(
        merged_shared.data,
        b"header\nline-a-by-1\nmid-1\nmid-2\nmid-3\nline-z-by-2\nfooter\n"
    );

    let (_, tree_listing): (_, ListTreeResponse) = harness
        .post_json(
            "/v1/query/tree",
            &bearer,
            &ListTreeRequest {
                repo: harness.repo.clone(),
                changeset: main_head,
                directory: None,
                recursive: true,
            },
        )
        .await?;
    let listed_paths: BTreeSet<&str> = tree_listing
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .collect();
    for expected in [
        "shared.txt",
        "dir1/file_1.txt",
        "dir2/file_2.txt",
        "extra/file_3.txt",
        "extra/file_4.txt",
        "extra/file_5.txt",
    ] {
        assert!(listed_paths.contains(expected), "missing {expected}");
    }

    assert_conflict_and_cas_error(
        &harness,
        &bearer,
        &main_ref,
        root.changeset.id,
        c1_id,
        main_head,
    )
    .await?;

    harness.server.shutdown().await?;
    Ok(())
}

async fn assert_conflict_and_cas_error(
    harness: &TestHarness,
    bearer: &str,
    main_ref: &RefName,
    root_id: ChangesetId,
    c1_id: ChangesetId,
    main_head: ChangesetId,
) -> Result<(), Box<dyn Error>> {
    let conflicting = seed_commit(
        harness,
        bearer,
        CommitSpec {
            parents: vec![root_id],
            files: &[(
                "shared.txt",
                FileMode::Regular,
                b"header\nline-a-conflicting\nmid-1\nmid-2\nmid-3\nline-z\nfooter\n",
            )],
            deltas: vec![("shared.txt", DeltaKind::Modified)],
            author: "agent:lander",
            message: "conflicting edit",
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?;

    let (land_status, land_conflict): (_, LandResponse) = harness
        .post_json(
            "/v1/vcs/land",
            bearer,
            &LandRequest {
                repo: harness.repo.clone(),
                changeset: conflicting.changeset.id,
                target_ref: main_ref.clone(),
                author: ActorId::parse("agent:lander")?,
                expected_head: None,
            },
        )
        .await?;
    assert_eq!(land_status, reqwest::StatusCode::OK);
    match land_conflict {
        LandResponse::Conflicts {
            current_head,
            conflicts,
        } => {
            assert_eq!(current_head, main_head);
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].path.as_str(), "shared.txt");
            assert_eq!(conflicts[0].kind, PathConflictKind::TextContent);
            assert_eq!(conflicts[0].hunks[0].base_lines, vec!["line-a"]);
            assert_eq!(conflicts[0].hunks[0].ours_lines, vec!["line-a-by-1"]);
            assert_eq!(
                conflicts[0].hunks[0].theirs_lines,
                vec!["line-a-conflicting"]
            );
        }
        LandResponse::Landed { .. } => return Err("expected land conflict".into()),
    }

    let (merge_status, merge_conflict): (_, MergeResponse) = harness
        .post_json(
            "/v1/vcs/merge",
            bearer,
            &MergeRequest {
                repo: harness.repo.clone(),
                base: None,
                ours: c1_id,
                theirs: conflicting.changeset.id,
                author: ActorId::parse("agent:lander")?,
                message: "merge attempt".to_owned(),
                target_ref: None,
            },
        )
        .await?;
    assert_eq!(merge_status, reqwest::StatusCode::OK);
    match merge_conflict {
        MergeResponse::Conflicts { base, conflicts } => {
            assert_eq!(base, root_id);
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].kind, PathConflictKind::TextContent);
        }
        MergeResponse::Clean { .. } => return Err("expected merge conflict".into()),
    }

    let (cas_status, cas_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/land",
            bearer,
            &LandRequest {
                repo: harness.repo.clone(),
                changeset: conflicting.changeset.id,
                target_ref: main_ref.clone(),
                author: ActorId::parse("agent:lander")?,
                expected_head: Some(root_id),
            },
        )
        .await?;
    assert_eq!(cas_status, reqwest::StatusCode::CONFLICT);
    assert_eq!(cas_err.code, ApiErrorCode::Conflict);
    Ok(())
}

async fn assert_read_and_tree_queries(
    harness: &TestHarness,
    bearer: &str,
    rebased_id: ChangesetId,
) -> Result<(), Box<dyn Error>> {
    let (r_status, full_read): (_, ReadFileResponse) = harness
        .post_json(
            "/v1/query/read",
            bearer,
            &ReadFileRequest {
                repo: harness.repo.clone(),
                changeset: rebased_id,
                path: CanonicalPath::parse("src/lib.rs")?,
                offset: None,
                limit_bytes: None,
            },
        )
        .await?;
    assert_eq!(r_status, reqwest::StatusCode::OK);
    assert_eq!(full_read.data, b"pub fn v1() {}\n");
    assert!(!full_read.truncated);

    let (_, partial_read): (_, ReadFileResponse) = harness
        .post_json(
            "/v1/query/read",
            bearer,
            &ReadFileRequest {
                repo: harness.repo.clone(),
                changeset: rebased_id,
                path: CanonicalPath::parse("src/lib.rs")?,
                offset: Some(4),
                limit_bytes: Some(5),
            },
        )
        .await?;
    assert_eq!(partial_read.data, b"fn v1");
    assert!(partial_read.truncated);
    assert_eq!(partial_read.total_size, 15);

    let (_, sym_read): (_, ReadFileResponse) = harness
        .post_json(
            "/v1/query/read",
            bearer,
            &ReadFileRequest {
                repo: harness.repo.clone(),
                changeset: rebased_id,
                path: CanonicalPath::parse("CURRENT")?,
                offset: None,
                limit_bytes: None,
            },
        )
        .await?;
    assert_eq!(sym_read.mode, FileMode::Symlink);
    assert_eq!(sym_read.data, b"src/lib.rs");

    let (_, src_tree): (_, ListTreeResponse) = harness
        .post_json(
            "/v1/query/tree",
            bearer,
            &ListTreeRequest {
                repo: harness.repo.clone(),
                changeset: rebased_id,
                directory: Some(CanonicalPath::parse("src")?),
                recursive: false,
            },
        )
        .await?;
    assert_eq!(src_tree.entries.len(), 2);

    let (_, full_tree): (_, ListTreeResponse) = harness
        .post_json(
            "/v1/query/tree",
            bearer,
            &ListTreeRequest {
                repo: harness.repo.clone(),
                changeset: rebased_id,
                directory: None,
                recursive: true,
            },
        )
        .await?;
    let all_paths: Vec<&str> = full_tree.entries.iter().map(|e| e.path.as_str()).collect();
    assert!(all_paths.contains(&"a/same.txt"));
    assert!(all_paths.contains(&"b/same.txt"));
    assert!(all_paths.contains(&"docs/guide.md"));
    Ok(())
}

async fn assert_diff_and_history_queries(
    harness: &TestHarness,
    bearer: &str,
    c0_id: ChangesetId,
    c1_id: ChangesetId,
    rebased_id: ChangesetId,
) -> Result<(), Box<dyn Error>> {
    let (_, full_diff): (_, DiffChangesetsResponse) = harness
        .post_json(
            "/v1/query/diff",
            bearer,
            &DiffChangesetsRequest {
                repo: harness.repo.clone(),
                base: c0_id,
                target: rebased_id,
                path_prefix: None,
            },
        )
        .await?;
    assert_eq!(full_diff.deltas.len(), 3);

    let (_, docs_diff): (_, DiffChangesetsResponse) = harness
        .post_json(
            "/v1/query/diff",
            bearer,
            &DiffChangesetsRequest {
                repo: harness.repo.clone(),
                base: c0_id,
                target: rebased_id,
                path_prefix: Some(CanonicalPath::parse("docs")?),
            },
        )
        .await?;
    assert_eq!(
        docs_diff.deltas,
        vec![PathDelta {
            path: CanonicalPath::parse("docs/guide.md")?,
            kind: DeltaKind::Added,
        }]
    );

    let (_, history): (_, LogHistoryResponse) = harness
        .post_json(
            "/v1/query/history",
            bearer,
            &LogHistoryRequest {
                repo: harness.repo.clone(),
                head: rebased_id,
                limit: 10,
            },
        )
        .await?;
    assert_eq!(
        history
            .changesets
            .iter()
            .map(|c| c.changeset.id)
            .collect::<Vec<_>>(),
        vec![rebased_id, c1_id, c0_id]
    );
    Ok(())
}

async fn assert_blame_and_affected_queries(
    harness: &TestHarness,
    bearer: &str,
    c0_id: ChangesetId,
    c1_id: ChangesetId,
    merged_id: ChangesetId,
) -> Result<(), Box<dyn Error>> {
    let (_, blame): (_, BlamePathResponse) = harness
        .post_json(
            "/v1/query/blame",
            bearer,
            &BlamePathRequest {
                repo: harness.repo.clone(),
                head: merged_id,
                path: CanonicalPath::parse("src/lib.rs")?,
                limit: 10,
            },
        )
        .await?;
    assert_eq!(
        blame
            .entries
            .iter()
            .map(|e| (e.changeset_id, e.kind))
            .collect::<Vec<_>>(),
        vec![(c1_id, DeltaKind::Modified), (c0_id, DeltaKind::Added)]
    );

    let (_, affected): (_, AffectedPathsResponse) = harness
        .post_json(
            "/v1/query/affected",
            bearer,
            &AffectedPathsRequest {
                repo: harness.repo.clone(),
                base: Some(c0_id),
                candidate: c1_id,
            },
        )
        .await?;
    assert_eq!(affected.deltas.len(), 2);
    let affected_dirs: Vec<Option<&str>> = affected
        .subtrees
        .iter()
        .map(|s| s.directory.as_ref().map(CanonicalPath::as_str))
        .collect();
    assert_eq!(affected_dirs, vec![None, Some("src")]);

    let (_, affected_from_empty): (_, AffectedPathsResponse) = harness
        .post_json(
            "/v1/query/affected",
            bearer,
            &AffectedPathsRequest {
                repo: harness.repo.clone(),
                base: None,
                candidate: c0_id,
            },
        )
        .await?;
    assert_eq!(affected_from_empty.deltas.len(), 5);
    Ok(())
}

async fn seed_query_history_graph(
    harness: &TestHarness,
    bearer: &str,
) -> Result<(ChangesetId, ChangesetId, ChangesetId), Box<dyn Error>> {
    let c0 = seed_commit(
        harness,
        bearer,
        CommitSpec {
            parents: Vec::new(),
            files: &[
                ("a/same.txt", FileMode::Regular, b"identical"),
                ("b/same.txt", FileMode::Regular, b"identical"),
                ("src/lib.rs", FileMode::Regular, b"pub fn v0() {}\n"),
                ("bin/run.sh", FileMode::Executable, b"#!/bin/sh\necho hi\n"),
                ("CURRENT", FileMode::Symlink, b"src/lib.rs"),
            ],
            deltas: vec![
                ("CURRENT", DeltaKind::Added),
                ("a/same.txt", DeltaKind::Added),
                ("b/same.txt", DeltaKind::Added),
                ("bin/run.sh", DeltaKind::Added),
                ("src/lib.rs", DeltaKind::Added),
            ],
            author: "agent:query-runner",
            message: "initial commit",
            update_ref: Some("refs/heads/main"),
            expected_ref_target: None,
        },
    )
    .await?;

    let c1 = seed_commit(
        harness,
        bearer,
        CommitSpec {
            parents: vec![c0.changeset.id],
            files: &[
                ("a/same.txt", FileMode::Regular, b"identical"),
                ("b/same.txt", FileMode::Regular, b"identical"),
                ("src/lib.rs", FileMode::Regular, b"pub fn v1() {}\n"),
                ("src/mod_a.rs", FileMode::Regular, b"pub fn a() {}\n"),
                ("bin/run.sh", FileMode::Executable, b"#!/bin/sh\necho hi\n"),
                ("CURRENT", FileMode::Symlink, b"src/lib.rs"),
            ],
            deltas: vec![
                ("src/lib.rs", DeltaKind::Modified),
                ("src/mod_a.rs", DeltaKind::Added),
            ],
            author: "agent:query-runner",
            message: "update lib and add mod_a",
            update_ref: Some("refs/heads/main"),
            expected_ref_target: Some(c0.changeset.id),
        },
    )
    .await?;

    let c2 = seed_commit(
        harness,
        bearer,
        CommitSpec {
            parents: vec![c0.changeset.id],
            files: &[
                ("a/same.txt", FileMode::Regular, b"identical"),
                ("b/same.txt", FileMode::Regular, b"identical"),
                ("src/lib.rs", FileMode::Regular, b"pub fn v0() {}\n"),
                ("bin/run.sh", FileMode::Executable, b"#!/bin/sh\necho hi\n"),
                ("CURRENT", FileMode::Symlink, b"src/lib.rs"),
                ("docs/guide.md", FileMode::Regular, b"# Guide\n"),
            ],
            deltas: vec![("docs/guide.md", DeltaKind::Added)],
            author: "agent:query-runner",
            message: "add guide",
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?;

    Ok((c0.changeset.id, c1.changeset.id, c2.changeset.id))
}

#[tokio::test]
async fn merge_rebase_and_all_six_checkout_free_queries_end_to_end() -> TestResult {
    let harness = TestHarness::new(false).await?;
    let bearer = harness.full_access_bearer("agent:query-runner")?;
    let (c0_id, c1_id, c2_id) = seed_query_history_graph(&harness, &bearer).await?;

    let (rebase_status, rebase_resp): (_, MergeResponse) = harness
        .post_json(
            "/v1/vcs/rebase",
            &bearer,
            &RebaseRequest {
                repo: harness.repo.clone(),
                source: c2_id,
                onto: c1_id,
                author: ActorId::parse("agent:query-runner")?,
            },
        )
        .await?;
    assert_eq!(rebase_status, reqwest::StatusCode::OK);
    let rebased_id = match rebase_resp {
        MergeResponse::Clean { changeset, .. } => {
            assert_eq!(changeset.parents, vec![c1_id]);
            changeset.id
        }
        MergeResponse::Conflicts { conflicts, .. } => {
            return Err(format!("unexpected rebase conflict: {conflicts:?}").into());
        }
    };

    let (merge_status, merge_resp): (_, MergeResponse) = harness
        .post_json(
            "/v1/vcs/merge",
            &bearer,
            &MergeRequest {
                repo: harness.repo.clone(),
                base: None,
                ours: c1_id,
                theirs: c2_id,
                author: ActorId::parse("agent:query-runner")?,
                message: "merge docs".to_owned(),
                target_ref: Some(RefName::parse("refs/heads/main")?),
            },
        )
        .await?;
    assert_eq!(merge_status, reqwest::StatusCode::OK);
    let merged_id = match merge_resp {
        MergeResponse::Clean { changeset, .. } => changeset.id,
        MergeResponse::Conflicts { conflicts, .. } => {
            return Err(format!("unexpected merge conflict: {conflicts:?}").into());
        }
    };

    let (cs_status, fetched_cs): (_, StoredChangeset) = harness
        .get_json(
            &format!("/v1/changesets/{}/{}", harness.repo, rebased_id),
            &bearer,
        )
        .await?;
    assert_eq!(cs_status, reqwest::StatusCode::OK);
    assert_eq!(fetched_cs.changeset.id, rebased_id);

    assert_read_and_tree_queries(&harness, &bearer, rebased_id).await?;
    assert_diff_and_history_queries(&harness, &bearer, c0_id, c1_id, rebased_id).await?;
    assert_blame_and_affected_queries(&harness, &bearer, c0_id, c1_id, merged_id).await?;

    harness.server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn http1_loopback_and_commit_path_scope() -> TestResult {
    let harness = TestHarness::new(false).await?;
    let full_bearer = harness.full_access_bearer("agent:full")?;

    let root = seed_commit(
        &harness,
        &full_bearer,
        CommitSpec {
            parents: Vec::new(),
            files: &[("crates/a/f.txt", FileMode::Regular, b"base\n")],
            deltas: vec![("crates/a/f.txt", DeltaKind::Added)],
            author: "agent:full",
            message: "root",
            update_ref: Some("refs/heads/main"),
            expected_ref_target: None,
        },
    )
    .await?;

    let http1_client = reqwest::Client::builder().no_proxy().http1_only().build()?;
    let h1_health = http1_client
        .get(format!("{}/v1/health", harness.server.base_url()))
        .send()
        .await?;
    assert_eq!(h1_health.status(), reqwest::StatusCode::OK);
    assert_eq!(h1_health.version(), reqwest::Version::HTTP_11);

    let scoped_write_bearer = harness.mint_bearer(
        "agent:scoped-committer",
        &harness.repo,
        vec![CanonicalPath::parse("crates/a")?],
        BTreeSet::from([Permission::Read, Permission::Write]),
        60_000,
    )?;
    let snap_a = upload_snapshot_via_http(
        &harness,
        &full_bearer,
        &[("crates/a/f.txt", FileMode::Regular, b"ours\n")],
    )
    .await?;
    let req = CommitRequest {
        repo: harness.repo.clone(),
        parents: vec![root.changeset.id],
        tree: snap_a.root,
        author: ActorId::parse("agent:scoped-committer")?,
        message: "edit a".to_owned(),
        deltas: vec![PathDelta {
            path: CanonicalPath::parse("crates/a/f.txt")?,
            kind: DeltaKind::Modified,
        }],
        update_ref: None,
        expected_ref_target: None,
    };
    let (ok_commit_status, commit_a): (_, CommitResponse) = harness
        .post_json("/v1/vcs/commit", &scoped_write_bearer, &req)
        .await?;
    assert_eq!(ok_commit_status, reqwest::StatusCode::OK);

    let escape_snap = upload_snapshot_via_http(
        &harness,
        &full_bearer,
        &[
            ("crates/a/f.txt", FileMode::Regular, b"base\n"),
            ("crates/b/f.txt", FileMode::Regular, b"escape\n"),
        ],
    )
    .await?;
    assert_scoped_commit_rejections(
        &harness,
        &scoped_write_bearer,
        root.changeset.id,
        snap_a.root,
        escape_snap.root,
    )
    .await?;

    let commit_b = seed_commit(
        &harness,
        &full_bearer,
        CommitSpec {
            parents: vec![root.changeset.id],
            files: &[("crates/a/f.txt", FileMode::Regular, b"theirs\n")],
            deltas: vec![("crates/a/f.txt", DeltaKind::Modified)],
            author: "agent:full",
            message: "theirs edit",
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?;
    let rebase_req = RebaseRequest {
        repo: harness.repo.clone(),
        source: commit_b.changeset.id,
        onto: commit_a.changeset.id,
        author: ActorId::parse("agent:full")?,
    };
    let (rb_status, rb_resp): (_, MergeResponse) = harness
        .post_json("/v1/vcs/rebase", &full_bearer, &rebase_req)
        .await?;
    assert_eq!(rb_status, reqwest::StatusCode::OK);
    assert!(matches!(rb_resp, MergeResponse::Conflicts { .. }));

    harness.server.shutdown().await?;
    Ok(())
}

async fn assert_scoped_commit_rejections(
    harness: &TestHarness,
    scoped_write_bearer: &str,
    root_id: ChangesetId,
    in_scope_tree_id: TreeId,
    escape_tree_id: TreeId,
) -> Result<(), Box<dyn Error>> {
    // Even if client spoofs deltas claiming only `crates/a/f.txt` (or empty deltas), server computes
    // authoritative diff including `crates/b/f.txt` and rejects with 403 PermissionDenied.
    let (outside_status, outside_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/commit",
            scoped_write_bearer,
            &CommitRequest {
                repo: harness.repo.clone(),
                parents: vec![root_id],
                tree: escape_tree_id,
                author: ActorId::parse("agent:scoped-committer")?,
                message: "escape with spoofed deltas".to_owned(),
                deltas: vec![PathDelta {
                    path: CanonicalPath::parse("crates/a/f.txt")?,
                    kind: DeltaKind::Modified,
                }],
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(outside_status, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(outside_err.code, ApiErrorCode::PermissionDenied);

    let (empty_delta_status, empty_delta_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/commit",
            scoped_write_bearer,
            &CommitRequest {
                repo: harness.repo.clone(),
                parents: vec![root_id],
                tree: escape_tree_id,
                author: ActorId::parse("agent:scoped-committer")?,
                message: "escape with empty deltas".to_owned(),
                deltas: Vec::new(),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(empty_delta_status, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(empty_delta_err.code, ApiErrorCode::PermissionDenied);

    let (ref_denied_status, _): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/commit",
            scoped_write_bearer,
            &CommitRequest {
                repo: harness.repo.clone(),
                parents: vec![root_id],
                tree: in_scope_tree_id,
                author: ActorId::parse("agent:scoped-committer")?,
                message: "no land perm".to_owned(),
                deltas: vec![PathDelta {
                    path: CanonicalPath::parse("crates/a/f.txt")?,
                    kind: DeltaKind::Modified,
                }],
                update_ref: Some(RefName::parse("refs/heads/main")?),
                expected_ref_target: Some(root_id),
            },
        )
        .await?;
    assert_eq!(ref_denied_status, reqwest::StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn query_and_cas_tree_hash_mismatch_edge_errors() -> TestResult {
    let harness = TestHarness::new(false).await?;
    let full_bearer = harness.full_access_bearer("agent:full")?;
    let root = seed_commit(
        &harness,
        &full_bearer,
        CommitSpec {
            parents: Vec::new(),
            files: &[("crates/a/f.txt", FileMode::Regular, b"base\n")],
            deltas: vec![("crates/a/f.txt", DeltaKind::Added)],
            author: "agent:full",
            message: "root",
            update_ref: Some("refs/heads/main"),
            expected_ref_target: None,
        },
    )
    .await?;

    let (missing_path_status, missing_err): (_, ApiError) = harness
        .post_json(
            "/v1/query/read",
            &full_bearer,
            &ReadFileRequest {
                repo: harness.repo.clone(),
                changeset: root.changeset.id,
                path: CanonicalPath::parse("does/not/exist.txt")?,
                offset: None,
                limit_bytes: None,
            },
        )
        .await?;
    assert_eq!(missing_path_status, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(missing_err.code, ApiErrorCode::NotFound);

    let (dir_read_status, dir_err): (_, ApiError) = harness
        .post_json(
            "/v1/query/read",
            &full_bearer,
            &ReadFileRequest {
                repo: harness.repo.clone(),
                changeset: root.changeset.id,
                path: CanonicalPath::parse("crates/a")?,
                offset: None,
                limit_bytes: None,
            },
        )
        .await?;
    assert_eq!(dir_read_status, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(dir_err.code, ApiErrorCode::InvalidRequest);

    let fake_tree = Tree::new();
    let bad_tree_id = ObjectId::Tree(TreeId::hash_canonical(b"wrong-tree-digest"));
    let fake_bytes = fake_tree.canonical_bytes()?;
    let (bad_tree_status, bad_tree_err): (_, ApiError) = harness
        .post_json(
            "/v1/cas/put-batch",
            &full_bearer,
            &vec![
                CasStreamFrame::Header {
                    id: bad_tree_id,
                    uncompressed_size: u64::try_from(fake_bytes.len())?,
                    encoding: ObjectEncoding::Raw,
                },
                CasStreamFrame::Chunk {
                    id: bad_tree_id,
                    chunk_index: 0,
                    data: fake_bytes,
                },
                CasStreamFrame::EndOfObject { id: bad_tree_id },
                CasStreamFrame::Done { object_count: 1 },
            ],
        )
        .await?;
    assert_eq!(bad_tree_status, reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(bad_tree_err.code, ApiErrorCode::HashMismatch);

    harness.server.shutdown().await?;
    Ok(())
}
