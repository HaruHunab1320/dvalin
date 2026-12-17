//! Comprehensive M6-B1 & M6-B2 security, isolation, `DoS` cap, coordinator, mTLS, `PoP`, and CLI tests.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CapabilityScope, CasStore, DeltaKind, EntryKind, FileMode,
    LeafEntry, LeafKind, MerkleTreeSnapshot, MetadataStore, ObjectId, Permission, RefName, RepoId,
    Tree, TreeEntry, TreeId, build_merkle_tree,
};
use dvalin_proto::v1::{
    ApiError, ApiErrorCode, BlamePathRequest, BlamePathResponse, CasStreamFrame, CommitRequest,
    CommitResponse, DiffChangesetsRequest, DiffChangesetsResponse, ForgeJobClaimRequest,
    ForgeJobClaimResponse, ForgeJobCompleteRequest, ForgeJobHeartbeatRequest, ForgeJobRecord,
    ForgeJobSpec, ForgeJobStatus, ForgeJobSubmitRequest, ForgeJobSubmitResponse,
    ForgeTargetOutcome, ForgeTrustTier, GetBatchRequest, HasManyRequest, HasManyResponse,
    LandRequest, ListTreeRequest, ListTreeResponse, LogHistoryRequest, LogHistoryResponse,
    MergeRequest, ObjectEncoding, POP_SIGNATURE_HEADER, POP_TIMESTAMP_HEADER, PutBatchResponse,
    ReadFileRequest, ReadFileResponse, RebaseRequest, SignedCapabilityToken,
    canonical_pop_signing_bytes,
};
use dvalin_server::{
    AuthVerifier, Ed25519Keypair, MAX_BLAME_LIMIT, MAX_GET_BATCH_IDS, MAX_HAS_MANY_IDS,
    MAX_LOG_LIMIT, MAX_PUT_BATCH_OBJECTS, MAX_READ_FILE_BYTES, MAX_REBASE_COMMITS,
    RevokeTokenRequest, RevokeTokenResponse, ServerError, ServerHandle, ServerState,
    checked_epoch_ms, commit_changeset, encode_bearer_token, ensure_rustls_provider,
    generate_keypair, generate_self_signed_tls, load_rustls_server_config,
    load_rustls_server_config_with_client_ca, load_snapshot_from_cas, mint_scoped_token,
    persist_snapshot_to_cas, rebase_changeset,
};
use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};
use reqwest::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;

type TestResult = Result<(), Box<dyn Error>>;
type SnapshotWithBlobs = (MerkleTreeSnapshot, BTreeMap<BlobId, Vec<u8>>);

struct SecurityHarness {
    _dir: tempfile::TempDir,
    cas: Arc<LocalNvmeCas>,
    store: Arc<SqliteMetadataStore>,
    issuer: Ed25519Keypair,
    repo_a: RepoId,
    repo_b: RepoId,
    server: ServerHandle,
    client: reqwest::Client,
}

impl SecurityHarness {
    async fn spawn(sqlite_forge: bool, require_pop: bool) -> Result<Self, Box<dyn Error>> {
        ensure_rustls_provider();
        let dir = tempfile::tempdir()?;
        let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
            dir.path().join("cas"),
        ))?);
        let store = Arc::new(
            SqliteMetadataStore::open(SqliteStoreConfig::new(dir.path().join("meta.db"))).await?,
        );
        let issuer = generate_keypair();
        let auth = Arc::new(
            AuthVerifier::new()
                .with_issuer(issuer.public_key())
                .with_require_pop(require_pop),
        );
        let mut state = ServerState::new(Arc::clone(&cas) as _, Arc::clone(&store) as _, auth);
        if sqlite_forge {
            state = state.with_sqlite_forge_queue(Arc::clone(&store));
        }
        let bundle = generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
        let tls = load_rustls_server_config(bundle.cert_pem.as_bytes(), bundle.key_pem.as_bytes())?;
        let cert = reqwest::Certificate::from_pem(bundle.cert_pem.as_bytes())?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .use_rustls_tls()
            .add_root_certificate(cert)
            .build()?;
        let server = ServerHandle::spawn_test_server(Some(tls), state).await?;
        Ok(Self {
            _dir: dir,
            cas,
            store,
            issuer,
            repo_a: RepoId::parse("repo-a")?,
            repo_b: RepoId::parse("repo-b")?,
            server,
            client,
        })
    }

    fn mint_token_for(
        &self,
        subject: &str,
        repo: &RepoId,
        permissions: BTreeSet<Permission>,
        subject_key: &Ed25519Keypair,
    ) -> Result<SignedCapabilityToken, Box<dyn Error>> {
        let now = checked_epoch_ms()?;
        Ok(mint_scoped_token(
            &self.issuer,
            ActorId::parse("authority:test")?,
            ActorId::parse(subject)?,
            subject_key.public_key(),
            CapabilityScope::new(repo.clone(), Vec::new(), permissions),
            now.saturating_sub(1_000),
            now.saturating_add(120_000),
        )?)
    }

    fn full_bearer(&self, subject: &str, repo: &RepoId) -> Result<String, Box<dyn Error>> {
        let kp = generate_keypair();
        let perms = BTreeSet::from([
            Permission::Read,
            Permission::Write,
            Permission::Land,
            Permission::Worker,
            Permission::Admin,
        ]);
        let tok = self.mint_token_for(subject, repo, perms, &kp)?;
        Ok(encode_bearer_token(&tok)?)
    }

    fn non_admin_bearer(
        &self,
        subject: &str,
        repo: &RepoId,
        perms: BTreeSet<Permission>,
    ) -> Result<String, Box<dyn Error>> {
        let kp = generate_keypair();
        let tok = self.mint_token_for(subject, repo, perms, &kp)?;
        Ok(encode_bearer_token(&tok)?)
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        bearer: &str,
        body: &Req,
    ) -> Result<(StatusCode, Resp), Box<dyn Error>> {
        let resp = self
            .client
            .post(format!("{}{path}", self.server.base_url()))
            .bearer_auth(bearer)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(body)?)
            .send()
            .await?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        Ok((status, serde_json::from_slice(&bytes)?))
    }

    async fn get_json<Resp: DeserializeOwned>(
        &self,
        path: &str,
        bearer: &str,
    ) -> Result<(StatusCode, Resp), Box<dyn Error>> {
        let resp = self
            .client
            .get(format!("{}{path}", self.server.base_url()))
            .bearer_auth(bearer)
            .send()
            .await?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        Ok((status, serde_json::from_slice(&bytes)?))
    }
}

fn build_snapshot(files: &[(&str, FileMode, &[u8])]) -> Result<SnapshotWithBlobs, Box<dyn Error>> {
    let mut leaves = Vec::with_capacity(files.len());
    let mut blobs = BTreeMap::new();
    for &(raw_path, mode, bytes) in files {
        let path = CanonicalPath::parse(raw_path)?;
        let blob_id = BlobId::hash_bytes(bytes);
        blobs.insert(blob_id, bytes.to_vec());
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
    Ok((snap, blobs))
}

fn encode_object_frames(
    id: ObjectId,
    bytes: &[u8],
    out: &mut Vec<CasStreamFrame>,
) -> Result<(), Box<dyn Error>> {
    out.push(CasStreamFrame::Header {
        id,
        uncompressed_size: u64::try_from(bytes.len())?,
        encoding: ObjectEncoding::Raw,
    });
    for (idx, chunk) in bytes.chunks(32 * 1024).enumerate() {
        out.push(CasStreamFrame::Chunk {
            id,
            chunk_index: u32::try_from(idx)?,
            data: chunk.to_vec(),
        });
    }
    out.push(CasStreamFrame::EndOfObject { id });
    Ok(())
}

async fn upload_objects_via_http(
    harness: &SecurityHarness,
    bearer: &str,
    repo: &RepoId,
    files: &[(&str, FileMode, &[u8])],
) -> Result<(MerkleTreeSnapshot, Vec<BlobId>, PutBatchResponse), Box<dyn Error>> {
    let (snap, blobs) = build_snapshot(files)?;
    let mut frames = Vec::new();
    let mut blob_ids = Vec::new();
    let mut count = 0_u64;
    for (blob_id, bytes) in &blobs {
        blob_ids.push(*blob_id);
        encode_object_frames(ObjectId::Blob(*blob_id), bytes, &mut frames)?;
        count = count.saturating_add(1);
    }
    for (tree_id, tree) in &snap.trees {
        let bytes = tree.canonical_bytes()?;
        encode_object_frames(ObjectId::Tree(*tree_id), &bytes, &mut frames)?;
        count = count.saturating_add(1);
    }
    frames.push(CasStreamFrame::Done {
        object_count: count,
    });

    let (status, resp): (_, PutBatchResponse) = harness
        .post_json(&format!("/v1/cas/put-batch?repo={repo}"), bearer, &frames)
        .await?;
    assert_eq!(status, StatusCode::OK);
    Ok((snap, blob_ids, resp))
}

#[tokio::test]
async fn cross_repo_cas_isolation_and_dedup_ownership() -> TestResult {
    let harness = SecurityHarness::spawn(false, false).await?;
    let bearer_a = harness.full_bearer("agent:alice", &harness.repo_a)?;
    let bearer_b = harness.full_bearer("agent:bob", &harness.repo_b)?;

    let secret_bytes = b"repo-a-top-secret";
    let shared_bytes = b"common-license-text";
    let (snap_a, _, _) = upload_objects_via_http(
        &harness,
        &bearer_a,
        &harness.repo_a,
        &[
            ("secret.txt", FileMode::Regular, secret_bytes),
            ("shared.txt", FileMode::Regular, shared_bytes),
        ],
    )
    .await?;
    let secret_blob = BlobId::hash_bytes(secret_bytes);
    let shared_blob = BlobId::hash_bytes(shared_bytes);

    let (hm_status, hm_resp): (_, HasManyResponse) = harness
        .post_json(
            "/v1/cas/has-many",
            &bearer_b,
            &HasManyRequest {
                repo: harness.repo_b.clone(),
                ids: vec![
                    ObjectId::Blob(secret_blob),
                    ObjectId::Blob(shared_blob),
                    ObjectId::Tree(snap_a.root),
                ],
            },
        )
        .await?;
    assert_eq!(hm_status, StatusCode::OK);
    assert_eq!(hm_resp.present, Vec::new());
    assert_eq!(hm_resp.missing.len(), 3);

    let (gb_status, gb_err): (_, ApiError) = harness
        .post_json(
            "/v1/cas/get-batch",
            &bearer_b,
            &GetBatchRequest {
                repo: harness.repo_b.clone(),
                ids: vec![ObjectId::Blob(secret_blob)],
                preferred_encoding: ObjectEncoding::Raw,
            },
        )
        .await?;
    assert_eq!(gb_status, StatusCode::NOT_FOUND);
    assert_eq!(gb_err.code, ApiErrorCode::NotFound);

    let (bad_commit_status, bad_commit_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/commit",
            &bearer_b,
            &CommitRequest {
                repo: harness.repo_b.clone(),
                parents: Vec::new(),
                tree: snap_a.root,
                author: ActorId::parse("agent:bob")?,
                message: "steal repo-a tree".to_owned(),
                deltas: Vec::new(),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(bad_commit_status, StatusCode::NOT_FOUND);
    assert_eq!(bad_commit_err.code, ApiErrorCode::NotFound);

    verify_repo_b_dedup_grant(&harness, &bearer_b, shared_bytes, shared_blob, secret_blob).await?;
    harness.server.shutdown().await?;
    Ok(())
}

async fn verify_repo_b_dedup_grant(
    harness: &SecurityHarness,
    bearer_b: &str,
    shared_bytes: &[u8],
    shared_blob: BlobId,
    secret_blob: BlobId,
) -> TestResult {
    let (snap_b, _, put_b) = upload_objects_via_http(
        harness,
        bearer_b,
        &harness.repo_b,
        &[("shared.txt", FileMode::Regular, shared_bytes)],
    )
    .await?;
    assert!(put_b.deduplicated.contains(&ObjectId::Blob(shared_blob)));

    let (hm_status, hm_resp): (_, HasManyResponse) = harness
        .post_json(
            "/v1/cas/has-many",
            bearer_b,
            &HasManyRequest {
                repo: harness.repo_b.clone(),
                ids: vec![ObjectId::Blob(shared_blob), ObjectId::Blob(secret_blob)],
            },
        )
        .await?;
    assert_eq!(hm_status, StatusCode::OK);
    assert_eq!(hm_resp.present, vec![ObjectId::Blob(shared_blob)]);
    assert_eq!(hm_resp.missing, vec![ObjectId::Blob(secret_blob)]);

    let (mix_status, _): (_, ApiError) = harness
        .post_json(
            "/v1/cas/get-batch",
            bearer_b,
            &GetBatchRequest {
                repo: harness.repo_b.clone(),
                ids: vec![ObjectId::Blob(shared_blob), ObjectId::Blob(secret_blob)],
                preferred_encoding: ObjectEncoding::Raw,
            },
        )
        .await?;
    assert_eq!(mix_status, StatusCode::NOT_FOUND);

    let (ok_gb, frames): (_, Vec<CasStreamFrame>) = harness
        .post_json(
            "/v1/cas/get-batch",
            bearer_b,
            &GetBatchRequest {
                repo: harness.repo_b.clone(),
                ids: vec![ObjectId::Blob(shared_blob)],
                preferred_encoding: ObjectEncoding::Raw,
            },
        )
        .await?;
    assert_eq!(ok_gb, StatusCode::OK);
    assert_ne!(frames, Vec::new());

    let (ok_commit, _): (_, CommitResponse) = harness
        .post_json(
            "/v1/vcs/commit",
            bearer_b,
            &CommitRequest {
                repo: harness.repo_b.clone(),
                parents: Vec::new(),
                tree: snap_b.root,
                author: ActorId::parse("agent:bob")?,
                message: "bob shared commit".to_owned(),
                deltas: Vec::new(),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(ok_commit, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn author_impersonation_server_deltas_and_conflict_audits() -> TestResult {
    let harness = SecurityHarness::spawn(false, false).await?;
    let admin_bearer = harness.full_bearer("agent:admin", &harness.repo_a)?;
    let dev_bearer = harness.non_admin_bearer(
        "agent:dev",
        &harness.repo_a,
        BTreeSet::from([Permission::Read, Permission::Write, Permission::Land]),
    )?;

    let (root_snap, _, _) = upload_objects_via_http(
        &harness,
        &dev_bearer,
        &harness.repo_a,
        &[("src/lib.rs", FileMode::Regular, b"v1\n")],
    )
    .await?;

    let (imp_status, imp_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/commit",
            &dev_bearer,
            &CommitRequest {
                repo: harness.repo_a.clone(),
                parents: Vec::new(),
                tree: root_snap.root,
                author: ActorId::parse("agent:victim")?,
                message: "impersonate".to_owned(),
                deltas: Vec::new(),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(imp_status, StatusCode::FORBIDDEN);
    assert_eq!(imp_err.code, ApiErrorCode::PermissionDenied);

    let (root_status, root_resp): (_, CommitResponse) = harness
        .post_json(
            "/v1/vcs/commit",
            &dev_bearer,
            &CommitRequest {
                repo: harness.repo_a.clone(),
                parents: Vec::new(),
                tree: root_snap.root,
                author: ActorId::parse("agent:dev")?,
                message: "root".to_owned(),
                deltas: Vec::new(),
                update_ref: Some(RefName::parse("refs/heads/main")?),
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(root_status, StatusCode::OK);
    assert_eq!(root_resp.changeset.deltas.len(), 1);
    assert_eq!(root_resp.changeset.deltas[0].kind, DeltaKind::Added);

    let (child_snap, _, _) = upload_objects_via_http(
        &harness,
        &admin_bearer,
        &harness.repo_a,
        &[
            ("src/lib.rs", FileMode::Regular, b"v2\n"),
            ("src/extra.rs", FileMode::Regular, b"new\n"),
        ],
    )
    .await?;
    let (child_status, child_resp): (_, CommitResponse) = harness
        .post_json(
            "/v1/vcs/commit",
            &admin_bearer,
            &CommitRequest {
                repo: harness.repo_a.clone(),
                parents: vec![root_resp.changeset.id],
                tree: child_snap.root,
                author: ActorId::parse("agent:delegated-bot")?,
                message: "admin on behalf".to_owned(),
                deltas: Vec::new(),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(child_status, StatusCode::OK);
    assert_eq!(child_resp.changeset.deltas.len(), 2);

    assert_impersonation_and_conflicts_on_vcs(
        &harness,
        &dev_bearer,
        root_resp.changeset.id,
        child_resp.changeset.id,
        child_snap.root,
    )
    .await?;
    harness.server.shutdown().await?;
    Ok(())
}

async fn assert_impersonation_and_conflicts_on_vcs(
    harness: &SecurityHarness,
    dev_bearer: &str,
    root_id: dvalin_core::ChangesetId,
    child_id: dvalin_core::ChangesetId,
    child_tree: TreeId,
) -> TestResult {
    let (merge_status, _): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/merge",
            dev_bearer,
            &MergeRequest {
                repo: harness.repo_a.clone(),
                base: None,
                ours: root_id,
                theirs: child_id,
                author: ActorId::parse("agent:other")?,
                message: "merge".to_owned(),
                target_ref: None,
            },
        )
        .await?;
    assert_eq!(merge_status, StatusCode::FORBIDDEN);

    let (rebase_status, _): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/rebase",
            dev_bearer,
            &RebaseRequest {
                repo: harness.repo_a.clone(),
                source: child_id,
                onto: root_id,
                author: ActorId::parse("agent:other")?,
            },
        )
        .await?;
    assert_eq!(rebase_status, StatusCode::FORBIDDEN);

    let (land_deny_status, _): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/land",
            dev_bearer,
            &LandRequest {
                repo: harness.repo_a.clone(),
                changeset: child_id,
                target_ref: RefName::parse("refs/heads/main")?,
                author: ActorId::parse("agent:other")?,
                expected_head: Some(root_id),
            },
        )
        .await?;
    assert_eq!(land_deny_status, StatusCode::FORBIDDEN);

    let (commit_conflict_status, _): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/commit",
            dev_bearer,
            &CommitRequest {
                repo: harness.repo_a.clone(),
                parents: vec![root_id],
                tree: child_tree,
                author: ActorId::parse("agent:dev")?,
                message: "stale expected".to_owned(),
                deltas: Vec::new(),
                update_ref: Some(RefName::parse("refs/heads/main")?),
                expected_ref_target: Some(child_id),
            },
        )
        .await?;
    assert_eq!(commit_conflict_status, StatusCode::CONFLICT);

    let (land_conflict_status, land_conflict_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/land",
            dev_bearer,
            &LandRequest {
                repo: harness.repo_a.clone(),
                changeset: child_id,
                target_ref: RefName::parse("refs/heads/main")?,
                author: ActorId::parse("agent:dev")?,
                expected_head: Some(child_id),
            },
        )
        .await?;
    assert_eq!(land_conflict_status, StatusCode::CONFLICT);
    assert_eq!(land_conflict_err.code, ApiErrorCode::Conflict);

    let audits = harness
        .store
        .list_audit_events(Some(&harness.repo_a), None, 100)
        .await?;
    let actions: BTreeSet<&str> = audits.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains("vcs.commit.conflict"));
    assert!(actions.contains("vcs.land.conflict"));
    Ok(())
}

#[tokio::test]
async fn symlink_escape_and_case_collision_rejected_on_commit() -> TestResult {
    let harness = SecurityHarness::spawn(false, false).await?;
    let bearer = harness.full_bearer("agent:alice", &harness.repo_a)?;

    let (escape_snap, _, _) = upload_objects_via_http(
        &harness,
        &bearer,
        &harness.repo_a,
        &[("sub/bad_link", FileMode::Symlink, b"../../../etc/passwd")],
    )
    .await?;
    let (sym_status, sym_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/commit",
            &bearer,
            &CommitRequest {
                repo: harness.repo_a.clone(),
                parents: Vec::new(),
                tree: escape_snap.root,
                author: ActorId::parse("agent:alice")?,
                message: "escaping symlink".to_owned(),
                deltas: Vec::new(),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(sym_status, StatusCode::BAD_REQUEST);
    assert_eq!(sym_err.code, ApiErrorCode::InvalidRequest);

    let upper = BlobId::hash_bytes(b"upper");
    let lower = BlobId::hash_bytes(b"lower");
    let mut bad_tree = Tree::new();
    bad_tree.insert(TreeEntry::new(
        "README.md",
        EntryKind::Blob { id: upper, size: 5 },
        FileMode::Regular,
    )?)?;
    bad_tree.insert(TreeEntry::new(
        "readme.md",
        EntryKind::Blob { id: lower, size: 5 },
        FileMode::Regular,
    )?)?;
    let bad_tree_id = bad_tree.compute_id()?;
    let bad_tree_bytes = bad_tree.canonical_bytes()?;
    let mut frames = Vec::new();
    encode_object_frames(ObjectId::Blob(upper), b"upper", &mut frames)?;
    encode_object_frames(ObjectId::Blob(lower), b"lower", &mut frames)?;
    encode_object_frames(ObjectId::Tree(bad_tree_id), &bad_tree_bytes, &mut frames)?;
    frames.push(CasStreamFrame::Done { object_count: 3 });
    let (put_st, _): (_, PutBatchResponse) = harness
        .post_json(
            &format!("/v1/cas/put-batch?repo={}", harness.repo_a),
            &bearer,
            &frames,
        )
        .await?;
    assert_eq!(put_st, StatusCode::OK);

    let (case_status, case_err): (_, ApiError) = harness
        .post_json(
            "/v1/vcs/commit",
            &bearer,
            &CommitRequest {
                repo: harness.repo_a.clone(),
                parents: Vec::new(),
                tree: bad_tree_id,
                author: ActorId::parse("agent:alice")?,
                message: "case collision".to_owned(),
                deltas: Vec::new(),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
    assert_eq!(case_status, StatusCode::BAD_REQUEST);
    assert_eq!(case_err.code, ApiErrorCode::InvalidRequest);

    harness.server.shutdown().await?;
    Ok(())
}

async fn persist_deep_tree_chain(
    cas: &dyn CasStore,
    depth: usize,
) -> Result<TreeId, Box<dyn Error>> {
    let leaf_blob = cas.put_blob(b"deep-leaf").await?;
    let mut current = Tree::new();
    current.insert(TreeEntry::new(
        "leaf.txt",
        EntryKind::Blob {
            id: leaf_blob,
            size: 9,
        },
        FileMode::Regular,
    )?)?;
    let mut current_id = cas.put_tree(&current).await?;
    for _ in 0..depth {
        let mut next = Tree::new();
        next.insert(TreeEntry::new(
            "n",
            EntryKind::Tree { id: current_id },
            FileMode::Directory,
        )?)?;
        current_id = cas.put_tree(&next).await?;
    }
    Ok(current_id)
}

#[tokio::test]
async fn merkle_depth_and_request_dos_caps_enforced() -> TestResult {
    let harness = SecurityHarness::spawn(false, false).await?;
    let bearer = harness.full_bearer("agent:alice", &harness.repo_a)?;

    let deep_root = persist_deep_tree_chain(&*harness.cas, 265).await?;
    assert!(matches!(
        load_snapshot_from_cas(&*harness.cas, deep_root).await,
        Err(ServerError::InvalidRequest(_))
    ));
    let deep_req = CommitRequest {
        repo: harness.repo_a.clone(),
        parents: Vec::new(),
        tree: deep_root,
        author: ActorId::parse("agent:alice")?,
        message: "too deep".to_owned(),
        deltas: Vec::new(),
        update_ref: None,
        expected_ref_target: None,
    };
    assert!(matches!(
        commit_changeset(&*harness.cas, &*harness.store, deep_req).await,
        Err(ServerError::InvalidRequest(_))
    ));

    let zero_oid = ObjectId::Blob(BlobId::hash_bytes(b"zero"));
    let (hm_cap, _): (_, ApiError) = harness
        .post_json(
            "/v1/cas/has-many",
            &bearer,
            &HasManyRequest {
                repo: harness.repo_a.clone(),
                ids: vec![zero_oid; MAX_HAS_MANY_IDS + 1],
            },
        )
        .await?;
    assert_eq!(hm_cap, StatusCode::BAD_REQUEST);

    let (gb_cap, _): (_, ApiError) = harness
        .post_json(
            "/v1/cas/get-batch",
            &bearer,
            &GetBatchRequest {
                repo: harness.repo_a.clone(),
                ids: vec![zero_oid; MAX_GET_BATCH_IDS + 1],
                preferred_encoding: ObjectEncoding::Raw,
            },
        )
        .await?;
    assert_eq!(gb_cap, StatusCode::BAD_REQUEST);

    let mut oversized_frames = Vec::with_capacity(MAX_PUT_BATCH_OBJECTS + 2);
    for _ in 0..=MAX_PUT_BATCH_OBJECTS {
        oversized_frames.push(CasStreamFrame::Header {
            id: zero_oid,
            uncompressed_size: 4,
            encoding: ObjectEncoding::Raw,
        });
    }
    let (pb_cap, _): (_, ApiError) = harness
        .post_json("/v1/cas/put-batch", &bearer, &oversized_frames)
        .await?;
    assert_eq!(pb_cap, StatusCode::BAD_REQUEST);

    verify_query_and_rebase_caps(&harness, &bearer).await?;
    harness.server.shutdown().await?;
    Ok(())
}

async fn verify_query_and_rebase_caps(harness: &SecurityHarness, bearer: &str) -> TestResult {
    let (small_snap, _, _) = upload_objects_via_http(
        harness,
        bearer,
        &harness.repo_a,
        &[("a.txt", FileMode::Regular, b"line1\nline2\n")],
    )
    .await?;
    let parent = commit_changeset(
        &*harness.cas,
        &*harness.store,
        CommitRequest {
            repo: harness.repo_a.clone(),
            parents: Vec::new(),
            tree: small_snap.root,
            author: ActorId::parse("agent:alice")?,
            message: "base".to_owned(),
            deltas: Vec::new(),
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?
    .changeset
    .id;

    let blame_st = verify_query_caps(harness, bearer, parent).await?;
    assert_eq!(blame_st, StatusCode::OK);

    verify_rebase_stack_cap(harness, bearer, parent).await
}

async fn verify_query_caps(
    harness: &SecurityHarness,
    bearer: &str,
    parent: dvalin_core::ChangesetId,
) -> Result<StatusCode, Box<dyn Error>> {
    let (read_st, read_res): (_, ReadFileResponse) = harness
        .post_json(
            "/v1/query/read",
            bearer,
            &ReadFileRequest {
                repo: harness.repo_a.clone(),
                changeset: parent,
                path: CanonicalPath::parse("a.txt")?,
                offset: Some(0),
                limit_bytes: Some(u64::try_from(MAX_READ_FILE_BYTES + 100)?),
            },
        )
        .await?;
    assert_eq!(read_st, StatusCode::OK);
    assert!(!read_res.truncated);

    let (tree_st, tree_res): (_, ListTreeResponse) = harness
        .post_json(
            "/v1/query/tree",
            bearer,
            &ListTreeRequest {
                repo: harness.repo_a.clone(),
                changeset: parent,
                directory: None,
                recursive: true,
            },
        )
        .await?;
    assert_eq!(tree_st, StatusCode::OK);
    assert_eq!(tree_res.entries.len(), 1);

    let (hist_st, hist_res): (_, LogHistoryResponse) = harness
        .post_json(
            "/v1/query/history",
            bearer,
            &LogHistoryRequest {
                repo: harness.repo_a.clone(),
                head: parent,
                limit: MAX_LOG_LIMIT + 50,
            },
        )
        .await?;
    assert_eq!(hist_st, StatusCode::OK);
    assert_eq!(hist_res.changesets.len(), 1);

    let (blame_st, blame_res): (_, BlamePathResponse) = harness
        .post_json(
            "/v1/query/blame",
            bearer,
            &BlamePathRequest {
                repo: harness.repo_a.clone(),
                head: parent,
                path: CanonicalPath::parse("a.txt")?,
                limit: MAX_BLAME_LIMIT + 50,
            },
        )
        .await?;
    assert_eq!(blame_res.entries.len(), 1);
    Ok(blame_st)
}

async fn verify_rebase_stack_cap(
    harness: &SecurityHarness,
    bearer: &str,
    mut parent: dvalin_core::ChangesetId,
) -> TestResult {
    let base_commit = parent;
    for idx in 0..=(MAX_REBASE_COMMITS + 1) {
        let content = format!("step-{idx}");
        harness.cas.put_blob(content.as_bytes()).await?;
        let (snap, _) = build_snapshot(&[("a.txt", FileMode::Regular, content.as_bytes())])?;
        persist_snapshot_to_cas(&*harness.cas, &snap).await?;
        parent = commit_changeset(
            &*harness.cas,
            &*harness.store,
            CommitRequest {
                repo: harness.repo_a.clone(),
                parents: vec![parent],
                tree: snap.root,
                author: ActorId::parse("agent:alice")?,
                message: format!("c{idx}"),
                deltas: Vec::new(),
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?
        .changeset
        .id;
    }

    let (diff_st, diff_res): (_, DiffChangesetsResponse) = harness
        .post_json(
            "/v1/query/diff",
            bearer,
            &DiffChangesetsRequest {
                repo: harness.repo_a.clone(),
                base: base_commit,
                target: parent,
                path_prefix: None,
            },
        )
        .await?;
    assert_eq!(diff_st, StatusCode::OK);
    assert_eq!(diff_res.deltas.len(), 1);

    assert!(matches!(
        rebase_changeset(
            &*harness.cas,
            &*harness.store,
            RebaseRequest {
                repo: harness.repo_a.clone(),
                source: parent,
                onto: base_commit,
                author: ActorId::parse("agent:alice")?,
            },
        )
        .await,
        Err(ServerError::InvalidRequest(_))
    ));
    Ok(())
}

async fn verify_forge_lifecycle(harness: &SecurityHarness) -> Result<(), Box<dyn Error>> {
    let bearer_a = harness.full_bearer("agent:worker-a", &harness.repo_a)?;
    let bearer_b = harness.non_admin_bearer(
        "agent:worker-b",
        &harness.repo_b,
        BTreeSet::from([Permission::Read, Permission::Worker]),
    )?;
    let tree_a = build_snapshot(&[("main.rs", FileMode::Regular, b"fn main() {}")])?
        .0
        .root;

    let (sub_status, sub_resp): (_, ForgeJobSubmitResponse) = harness
        .post_json(
            "/v1/forge/jobs",
            &bearer_a,
            &ForgeJobSubmitRequest {
                spec: ForgeJobSpec {
                    repo: harness.repo_a.clone(),
                    target_ref: RefName::parse("refs/heads/main")?,
                    base_tree: None,
                    head_tree: tree_a,
                    trust_tier: ForgeTrustTier::Main,
                    requested_by: ActorId::parse("agent:worker-a")?,
                    targets: vec!["unit".to_owned()],
                },
            },
        )
        .await?;
    assert_eq!(sub_status, StatusCode::CREATED);
    assert_eq!(sub_resp.job.status, ForgeJobStatus::Queued);
    let job_id = sub_resp.job.job_id;

    let metrics_text = harness
        .client
        .get(format!("{}/metrics", harness.server.base_url()))
        .bearer_auth(&bearer_a)
        .send()
        .await?
        .text()
        .await?;
    assert!(metrics_text.contains("dvalin_forge_queue_depth 1"));

    let (cross_get_status, _): (_, ApiError) = harness
        .get_json(&format!("/v1/forge/jobs/{job_id}"), &bearer_b)
        .await?;
    assert_eq!(cross_get_status, StatusCode::FORBIDDEN);

    let (other_claim_status, other_claim_resp): (_, ForgeJobClaimResponse) = harness
        .post_json(
            "/v1/forge/jobs/claim",
            &bearer_b,
            &ForgeJobClaimRequest {
                worker_id: "worker-b".to_owned(),
                max_jobs: 4,
                lease_secs: 60,
            },
        )
        .await?;
    assert_eq!(other_claim_status, StatusCode::OK);
    assert_eq!(other_claim_resp.jobs, Vec::new());

    let (owner_claim_status, owner_claim_resp): (_, ForgeJobClaimResponse) = harness
        .post_json(
            "/v1/forge/jobs/claim",
            &bearer_a,
            &ForgeJobClaimRequest {
                worker_id: "worker-a".to_owned(),
                max_jobs: 4,
                lease_secs: 60,
            },
        )
        .await?;
    assert_eq!(owner_claim_status, StatusCode::OK);
    assert_eq!(owner_claim_resp.jobs.len(), 1);
    let lease_id = owner_claim_resp.jobs[0].lease_id.clone();

    verify_forge_heartbeat_and_complete(harness, &bearer_a, &job_id, &lease_id).await
}

async fn verify_forge_heartbeat_and_complete(
    harness: &SecurityHarness,
    bearer_a: &str,
    job_id: &str,
    lease_id: &str,
) -> TestResult {
    let (hb_status, hb_rec): (_, ForgeJobRecord) = harness
        .post_json(
            &format!("/v1/forge/jobs/{job_id}/heartbeat"),
            bearer_a,
            &ForgeJobHeartbeatRequest {
                worker_id: "worker-a".to_owned(),
                lease_id: lease_id.to_owned(),
                extend_secs: 120,
            },
        )
        .await?;
    assert_eq!(hb_status, StatusCode::OK);
    assert_eq!(hb_rec.status, ForgeJobStatus::Running);

    let (stale_hb_status, _): (_, ApiError) = harness
        .post_json(
            &format!("/v1/forge/jobs/{job_id}/heartbeat"),
            bearer_a,
            &ForgeJobHeartbeatRequest {
                worker_id: "worker-a".to_owned(),
                lease_id: "wrong-lease".to_owned(),
                extend_secs: 120,
            },
        )
        .await?;
    assert_eq!(stale_hb_status, StatusCode::CONFLICT);

    let outcome = ForgeTargetOutcome {
        target_name: "unit".to_owned(),
        exit_code: 0,
        cache_hit: false,
        duration_ms: 42,
        stdout_blob: BlobId::hash_bytes(b"ok"),
        stderr_blob: BlobId::hash_bytes(b""),
    };
    let (done_status, done_rec): (_, ForgeJobRecord) = harness
        .post_json(
            &format!("/v1/forge/jobs/{job_id}/complete"),
            bearer_a,
            &ForgeJobCompleteRequest {
                worker_id: "worker-a".to_owned(),
                lease_id: lease_id.to_owned(),
                status: ForgeJobStatus::Passed,
                outcomes: vec![outcome],
                error: None,
            },
        )
        .await?;
    assert_eq!(done_status, StatusCode::OK);
    assert_eq!(done_rec.status, ForgeJobStatus::Passed);
    assert_eq!(done_rec.outcomes.len(), 1);
    let metrics_after_done = harness
        .client
        .get(format!("{}/metrics", harness.server.base_url()))
        .bearer_auth(bearer_a)
        .send()
        .await?
        .text()
        .await?;
    assert!(metrics_after_done.contains("dvalin_forge_queue_depth 0"));
    Ok(())
}

#[tokio::test]
async fn forge_coordinator_endpoints_work_in_memory_and_with_sqlite() -> TestResult {
    let mem_harness = SecurityHarness::spawn(false, false).await?;
    verify_forge_lifecycle(&mem_harness).await?;
    mem_harness.server.shutdown().await?;

    let sql_harness = SecurityHarness::spawn(true, false).await?;
    verify_forge_lifecycle(&sql_harness).await?;
    sql_harness.server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn token_revocation_and_pop_enforcement_over_http() -> TestResult {
    let harness = SecurityHarness::spawn(false, true).await?;
    let admin_kp = generate_keypair();
    let admin_tok = harness.mint_token_for(
        "agent:admin",
        &harness.repo_a,
        BTreeSet::from([Permission::Admin]),
        &admin_kp,
    )?;
    let admin_bearer = encode_bearer_token(&admin_tok)?;

    let user_kp = generate_keypair();
    let user_tok = harness.mint_token_for(
        "agent:user",
        &harness.repo_a,
        BTreeSet::from([Permission::Read]),
        &user_kp,
    )?;
    let user_bearer = encode_bearer_token(&user_tok)?;

    let refs_path = format!("/v1/refs/{}", harness.repo_a);
    let missing_pop = harness
        .client
        .get(format!("{}{refs_path}", harness.server.base_url()))
        .bearer_auth(&user_bearer)
        .send()
        .await?;
    assert_eq!(missing_pop.status(), StatusCode::UNAUTHORIZED);

    let ts = checked_epoch_ms()?;
    let user_sig = user_kp
        .sign(&canonical_pop_signing_bytes(
            "GET",
            &refs_path,
            &user_tok.payload.token_id,
            ts,
        ))
        .to_hex();
    let valid_pop = harness
        .client
        .get(format!("{}{refs_path}", harness.server.base_url()))
        .bearer_auth(&user_bearer)
        .header(POP_TIMESTAMP_HEADER, ts.to_string())
        .header(POP_SIGNATURE_HEADER, &user_sig)
        .send()
        .await?;
    assert_eq!(valid_pop.status(), StatusCode::OK);

    let revoke_path = "/v1/auth/revoke";
    let rev_ts = checked_epoch_ms()?;
    let rev_sig = admin_kp
        .sign(&canonical_pop_signing_bytes(
            "POST",
            revoke_path,
            &admin_tok.payload.token_id,
            rev_ts,
        ))
        .to_hex();
    let rev_resp = harness
        .client
        .post(format!("{}{revoke_path}", harness.server.base_url()))
        .bearer_auth(&admin_bearer)
        .header("content-type", "application/json")
        .header(POP_TIMESTAMP_HEADER, rev_ts.to_string())
        .header(POP_SIGNATURE_HEADER, rev_sig)
        .body(serde_json::to_vec(&RevokeTokenRequest {
            token_id: user_tok.payload.token_id.clone(),
            repo: Some(harness.repo_a.clone()),
            reason: Some("key rotation".to_owned()),
        })?)
        .send()
        .await?;
    assert_eq!(rev_resp.status(), StatusCode::OK);
    let rev_body: RevokeTokenResponse = serde_json::from_slice(&rev_resp.bytes().await?)?;
    assert_eq!(rev_body.token_id, user_tok.payload.token_id);

    let after_revoke = harness
        .client
        .get(format!("{}{refs_path}", harness.server.base_url()))
        .bearer_auth(&user_bearer)
        .header(POP_TIMESTAMP_HEADER, ts.to_string())
        .header(POP_SIGNATURE_HEADER, user_sig)
        .send()
        .await?;
    assert_eq!(after_revoke.status(), StatusCode::UNAUTHORIZED);

    harness.server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn mtls_client_certificate_enforcement_accepts_trusted_and_rejects_missing() -> TestResult {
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
    let state = ServerState::new(cas, store, auth);

    let server_tls = generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    let client_tls = generate_self_signed_tls(&["client.local".to_owned()])?;
    let tls_cfg = load_rustls_server_config_with_client_ca(
        server_tls.cert_pem.as_bytes(),
        server_tls.key_pem.as_bytes(),
        Some(client_tls.cert_pem.as_bytes()),
    )?;
    let server = ServerHandle::spawn_test_server(Some(tls_cfg), state).await?;
    let server_root = reqwest::Certificate::from_pem(server_tls.cert_pem.as_bytes())?;

    let mut client_identity_pem = client_tls.cert_pem.clone();
    client_identity_pem.push_str(&client_tls.key_pem);
    let client_identity = reqwest::Identity::from_pem(client_identity_pem.as_bytes())?;

    let mtls_client = reqwest::Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .add_root_certificate(server_root.clone())
        .identity(client_identity)
        .build()?;
    let ok = mtls_client
        .get(format!("{}/v1/health", server.base_url()))
        .send()
        .await?;
    assert_eq!(ok.status(), StatusCode::OK);

    let no_cert_client = reqwest::Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .add_root_certificate(server_root)
        .build()?;
    let no_cert_res = no_cert_client
        .get(format!("{}/v1/health", server.base_url()))
        .send()
        .await;
    assert!(no_cert_res.is_err());

    server.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "expected 0o600 for {}", path.display());
    Ok(())
}

#[cfg(not(unix))]
fn assert_mode_0600(_path: &Path) -> Result<(), Box<dyn Error>> {
    Ok(())
}

#[tokio::test]
async fn cli_hardening_serve_flags_key_modes_revoke_and_audits() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_dvalind");
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("state");

    let non_loopback = Command::new(bin)
        .args([
            "serve",
            "--listen",
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).to_string(),
            "--data-dir",
            &data_dir.to_string_lossy(),
            "--insecure-http",
        ])
        .output()?;
    assert!(!non_loopback.status.success());

    let partial_tls = Command::new(bin)
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--data-dir",
            &data_dir.to_string_lossy(),
            "--tls-cert",
            &dir.path().join("missing.crt").to_string_lossy(),
        ])
        .output()?;
    assert!(!partial_tls.status.success());

    let key_out = dir.path().join("issuer.json");
    assert!(
        Command::new(bin)
            .args(["keygen", "--out", &key_out.to_string_lossy()])
            .output()?
            .status
            .success()
    );
    assert_mode_0600(&key_out)?;

    let tls_cert = dir.path().join("srv.crt");
    let tls_key = dir.path().join("srv.key");
    assert!(
        Command::new(bin)
            .args([
                "tls-init",
                "--cert-out",
                &tls_cert.to_string_lossy(),
                "--key-out",
                &tls_key.to_string_lossy(),
            ])
            .output()?
            .status
            .success()
    );
    assert_mode_0600(&tls_key)?;

    fs::create_dir_all(&data_dir)?;
    drop(SqliteMetadataStore::open(SqliteStoreConfig::new(data_dir.join("meta.db"))).await?);

    let mint_out = Command::new(bin)
        .args([
            "mint-token",
            "--issuer-secret",
            &key_out.to_string_lossy(),
            "--subject",
            "agent:cli",
            "--repo",
            "dvalin",
            "--permissions",
            "read",
            "--data-dir",
            &data_dir.to_string_lossy(),
        ])
        .output()?;
    assert!(mint_out.status.success());
    let mint_json: serde_json::Value = serde_json::from_slice(&mint_out.stdout)?;
    let token_b64 = mint_json["bearer"]
        .as_str()
        .ok_or("missing bearer field in mint-token output")?;
    let decoded = dvalin_server::decode_bearer_token(token_b64)?;

    assert!(
        Command::new(bin)
            .args([
                "revoke-token",
                "--data-dir",
                &data_dir.to_string_lossy(),
                "--token-id",
                &decoded.payload.token_id,
                "--reason",
                "cli test",
            ])
            .output()?
            .status
            .success()
    );

    let store = SqliteMetadataStore::open(SqliteStoreConfig::new(data_dir.join("meta.db"))).await?;
    assert!(store.is_token_revoked(&decoded.payload.token_id).await?);
    let audits = store.list_audit_events(None, None, 50).await?;
    let actions: BTreeSet<&str> = audits.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains("cli.mint_token"));
    assert!(actions.contains("cli.revoke_token"));
    Ok(())
}
