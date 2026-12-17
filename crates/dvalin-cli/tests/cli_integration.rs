//! End-to-end integration tests for `dvalin-cli` against a local mock `axum` `/v1/...` server.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_cli::{
    CliApp, CliError, ConflictDetail, DvalinClient, DvalinClientConfig, InitOutput,
    MAX_PUT_BATCH_BYTES, MAX_PUT_BATCH_FRAMES, WorkspaceConfig, config_file_path,
    decode_bearer_token, decode_frames_into_cas, encode_objects_as_frames, sync_tree_from_server,
    verify_capability_token,
};
use dvalin_core::{
    ActorId, BlameEntry, BlobId, CanonicalPath, CasStore, Changeset, ChangesetBody, ChangesetId,
    DeltaKind, DvalinError, EntryKind, FileMode, LeafEntry, LeafKind, ObjectId, PathDelta,
    Permission, RefName, RefRecord, RepoId, StoredChangeset, Tree, TreeEntry, TreeId,
    TreeMergeOutcome, WalSeq, affected_subtrees, build_merkle_tree, diff_trees, merge_trees,
};
use dvalin_proto::v1::{
    AffectedPathsRequest, AffectedPathsResponse, AffectedSubtree, ApiError, ApiErrorCode,
    BlamePathRequest, BlamePathResponse, CasStreamFrame, CliExitCode, CliJsonEnvelope,
    CommitRequest, CommitResponse, DiffChangesetsRequest, DiffChangesetsResponse, GetBatchRequest,
    HasManyRequest, HasManyResponse, LandRequest, LandResponse, ListTreeRequest, ListTreeResponse,
    LogHistoryRequest, LogHistoryResponse, MergeConflictHunk, MergeRequest, MergeResponse,
    NdjsonEvent, ObjectEncoding, PathConflict, PathConflictKind, PutBatchResponse, ReadFileRequest,
    ReadFileResponse, RebaseRequest, TreeListingItem,
};
use ed25519_dalek::VerifyingKey;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Clone)]
struct MockServerState {
    cas: LocalNvmeCas,
    inner: Arc<Mutex<MockInner>>,
}

struct MockInner {
    next_seq: u64,
    changesets: HashMap<ChangesetId, StoredChangeset>,
    refs: BTreeMap<(RepoId, RefName), RefRecord>,
    trusted_issuer: Option<VerifyingKey>,
}

impl MockServerState {
    fn new(cas: LocalNvmeCas) -> Self {
        Self {
            cas,
            inner: Arc::new(Mutex::new(MockInner {
                next_seq: 1,
                changesets: HashMap::new(),
                refs: BTreeMap::new(),
                trusted_issuer: None,
            })),
        }
    }

    fn set_trusted_issuer(&self, key: VerifyingKey) -> Result<(), Box<dyn std::error::Error>> {
        let mut guard = self.inner.lock().map_err(|_| "poisoned mock server lock")?;
        guard.trusted_issuer = Some(key);
        Ok(())
    }

    fn set_ref(
        &self,
        repo: RepoId,
        name: RefName,
        target: ChangesetId,
        version: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut guard = self.inner.lock().map_err(|_| "poisoned mock server lock")?;
        guard.refs.insert(
            (repo.clone(), name.clone()),
            RefRecord {
                repo,
                name,
                target,
                version,
                updated_at_ms: 1_700_000_000_000,
            },
        );
        Ok(())
    }
}

fn api_error_response(
    status: StatusCode,
    code: ApiErrorCode,
    message: impl Into<String>,
) -> Response {
    (
        status,
        Json(ApiError {
            code,
            message: message.into(),
            detail: None,
            retryable: code == ApiErrorCode::Conflict,
        }),
    )
        .into_response()
}

fn authorize(
    state: &MockServerState,
    headers: &HeaderMap,
    repo: &RepoId,
    required_perm: Permission,
) -> Result<(), Box<Response>> {
    let trusted = {
        let guard = state.inner.lock().map_err(|_| {
            Box::new(api_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::Internal,
                "lock poisoned",
            ))
        })?;
        guard.trusted_issuer
    };

    let Some(verifying_key) = trusted else {
        return Ok(());
    };

    let Some(raw_auth) = headers.get(axum::http::header::AUTHORIZATION) else {
        return Err(Box::new(api_error_response(
            StatusCode::UNAUTHORIZED,
            ApiErrorCode::Unauthenticated,
            "missing Authorization header",
        )));
    };
    let Ok(auth_str) = raw_auth.to_str() else {
        return Err(Box::new(api_error_response(
            StatusCode::UNAUTHORIZED,
            ApiErrorCode::Unauthenticated,
            "invalid Authorization header encoding",
        )));
    };
    let Some(bearer) = auth_str.strip_prefix("Bearer ") else {
        return Err(Box::new(api_error_response(
            StatusCode::UNAUTHORIZED,
            ApiErrorCode::Unauthenticated,
            "expected Bearer token",
        )));
    };
    let Ok(token) = decode_bearer_token(bearer) else {
        return Err(Box::new(api_error_response(
            StatusCode::UNAUTHORIZED,
            ApiErrorCode::Unauthenticated,
            "malformed signed capability token",
        )));
    };
    if verify_capability_token(&token, &verifying_key).is_err() {
        return Err(Box::new(api_error_response(
            StatusCode::UNAUTHORIZED,
            ApiErrorCode::Unauthenticated,
            "invalid capability token signature",
        )));
    }
    if !token.payload.scope.allows(repo, required_perm, None)
        && !token.payload.scope.permissions.contains(&required_perm)
    {
        return Err(Box::new(api_error_response(
            StatusCode::FORBIDDEN,
            ApiErrorCode::PermissionDenied,
            format!("token lacks `{required_perm:?}` permission for `{repo}`"),
        )));
    }
    Ok(())
}

async fn handle_health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn handle_has_many(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<HasManyRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Read) {
        return *resp;
    }
    let Ok(flags) = state.cas.has_many(&req.ids).await else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "cas has_many failed",
        );
    };
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for (id, exists) in req.ids.into_iter().zip(flags) {
        if exists {
            present.push(id);
        } else {
            missing.push(id);
        }
    }
    Json(HasManyResponse { present, missing }).into_response()
}

async fn handle_put_batch(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(frames): Json<Vec<CasStreamFrame>>,
) -> Response {
    let trusted = state.inner.lock().ok().and_then(|g| g.trusted_issuer);
    if trusted.is_some()
        && let Err(resp) = authorize(
            &state,
            &headers,
            &RepoId::parse("dvalin").unwrap_or_else(|_| unreachable!()),
            Permission::Write,
        )
    {
        return *resp;
    }

    let mut candidate_ids = Vec::new();
    let mut bytes_received = 0u64;
    for frame in &frames {
        match frame {
            CasStreamFrame::Header { id, .. } => candidate_ids.push(*id),
            CasStreamFrame::Chunk { data, .. } => {
                bytes_received =
                    bytes_received.saturating_add(u64::try_from(data.len()).unwrap_or(0));
            }
            CasStreamFrame::EndOfObject { .. } | CasStreamFrame::Done { .. } => {}
        }
    }

    let pre_flags = state
        .cas
        .has_many(&candidate_ids)
        .await
        .unwrap_or_else(|_| vec![false; candidate_ids.len()]);
    if let Err(err) = decode_frames_into_cas(&frames, &candidate_ids, &state.cas).await {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            ApiErrorCode::InvalidRequest,
            err.to_string(),
        );
    }

    let mut stored = Vec::new();
    let mut deduplicated = Vec::new();
    for (id, existed) in candidate_ids.into_iter().zip(pre_flags) {
        if existed {
            deduplicated.push(id);
        } else {
            stored.push(id);
        }
    }
    Json(PutBatchResponse {
        stored,
        deduplicated,
        bytes_received,
    })
    .into_response()
}

async fn handle_get_batch(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<GetBatchRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Read) {
        return *resp;
    }
    let mut sizes = BTreeMap::new();
    for &id in &req.ids {
        let len = match id {
            dvalin_core::ObjectId::Blob(b) => match state.cas.get_blob(&b).await {
                Ok(bytes) => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                Err(_) => {
                    return api_error_response(
                        StatusCode::NOT_FOUND,
                        ApiErrorCode::NotFound,
                        format!("missing blob {b}"),
                    );
                }
            },
            dvalin_core::ObjectId::Tree(t) => match state.cas.get_tree(&t).await {
                Ok(tree) => {
                    u64::try_from(tree.canonical_bytes().map_or(0, |v| v.len())).unwrap_or(u64::MAX)
                }
                Err(_) => {
                    return api_error_response(
                        StatusCode::NOT_FOUND,
                        ApiErrorCode::NotFound,
                        format!("missing tree {t}"),
                    );
                }
            },
        };
        sizes.insert(id, len);
    }

    match encode_objects_as_frames(&state.cas, &req.ids, &sizes, req.preferred_encoding).await {
        Ok(frames) => Json(frames).into_response(),
        Err(err) => api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            err.to_string(),
        ),
    }
}

async fn handle_list_refs(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    AxumPath(repo_raw): AxumPath<String>,
) -> Response {
    let Ok(repo) = RepoId::parse(&repo_raw) else {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            ApiErrorCode::InvalidRequest,
            "invalid repo",
        );
    };
    if let Err(resp) = authorize(&state, &headers, &repo, Permission::Read) {
        return *resp;
    }
    let Ok(guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock poisoned",
        );
    };
    let refs: Vec<RefRecord> = guard
        .refs
        .iter()
        .filter(|((r, _), _)| r == &repo)
        .map(|(_, rec)| rec.clone())
        .collect();
    Json(refs).into_response()
}

async fn handle_get_changeset(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    AxumPath((repo_raw, cs_raw)): AxumPath<(String, String)>,
) -> Response {
    let (Ok(repo), Ok(cs_id)) = (RepoId::parse(&repo_raw), ChangesetId::from_hex(&cs_raw)) else {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            ApiErrorCode::InvalidRequest,
            "invalid repo or changeset",
        );
    };
    if let Err(resp) = authorize(&state, &headers, &repo, Permission::Read) {
        return *resp;
    }
    let Ok(guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock poisoned",
        );
    };
    match guard.changesets.get(&cs_id) {
        Some(stored) if stored.changeset.repo == repo => Json(stored.clone()).into_response(),
        _ => api_error_response(
            StatusCode::NOT_FOUND,
            ApiErrorCode::NotFound,
            format!("changeset `{cs_id}` not found"),
        ),
    }
}

async fn handle_commit(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<CommitRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Write) {
        return *resp;
    }
    let Ok(mut guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock poisoned",
        );
    };

    if let Some(ref_name) = &req.update_ref {
        let current = guard
            .refs
            .get(&(req.repo.clone(), ref_name.clone()))
            .map(|r| r.target);
        if current != req.expected_ref_target {
            return api_error_response(
                StatusCode::CONFLICT,
                ApiErrorCode::Conflict,
                format!("ref `{ref_name}` head mismatch"),
            );
        }
    }

    let seq = WalSeq(guard.next_seq);
    guard.next_seq += 1;
    let Ok(changeset) = Changeset::from_body(ChangesetBody {
        repo: req.repo.clone(),
        parents: req.parents,
        tree: req.tree,
        author: req.author,
        timestamp_ms: 1_700_000_000_000 + i64::try_from(seq.0).unwrap_or(0),
        message: req.message,
        deltas: req.deltas,
        metadata: BTreeMap::new(),
    }) else {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            ApiErrorCode::InvalidRequest,
            "invalid changeset body",
        );
    };
    let stored = StoredChangeset {
        seq,
        changeset: changeset.clone(),
    };
    guard.changesets.insert(changeset.id, stored);

    let ref_version = req.update_ref.map(|ref_name| {
        let next_ver = guard
            .refs
            .get(&(req.repo.clone(), ref_name.clone()))
            .map_or(1, |r| r.version + 1);
        guard.refs.insert(
            (req.repo.clone(), ref_name.clone()),
            RefRecord {
                repo: req.repo.clone(),
                name: ref_name,
                target: changeset.id,
                version: next_ver,
                updated_at_ms: changeset.timestamp_ms,
            },
        );
        next_ver
    });

    Json(CommitResponse {
        changeset,
        seq,
        ref_version,
    })
    .into_response()
}

async fn collect_trees_map(
    cas: &LocalNvmeCas,
    root: TreeId,
) -> Result<BTreeMap<TreeId, Tree>, String> {
    let mut map = BTreeMap::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if map.contains_key(&id) {
            continue;
        }
        let tree = cas.get_tree(&id).await.map_err(|e| e.to_string())?;
        for entry in tree.entries() {
            if let EntryKind::Tree { id: child } = entry.kind {
                stack.push(child);
            }
        }
        map.insert(id, tree);
    }
    Ok(map)
}

async fn handle_land(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<LandRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Land) {
        return *resp;
    }
    let (candidate, current_ref) = match load_land_inputs(&state, &req) {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };
    let Some(curr_ref) = current_ref else {
        return fast_forward_land(&state, req, &candidate, 1);
    };
    if candidate.changeset.parents.first() == Some(&curr_ref.target) {
        return fast_forward_land(&state, req, &candidate, curr_ref.version + 1);
    }
    perform_land_merge(&state, req, candidate, curr_ref).await
}

fn load_land_inputs(
    state: &MockServerState,
    req: &LandRequest,
) -> Result<(StoredChangeset, Option<RefRecord>), Box<Response>> {
    let guard = state.inner.lock().map_err(|_| {
        Box::new(api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock poisoned",
        ))
    })?;
    let cand = guard
        .changesets
        .get(&req.changeset)
        .cloned()
        .ok_or_else(|| {
            Box::new(api_error_response(
                StatusCode::NOT_FOUND,
                ApiErrorCode::NotFound,
                format!("changeset `{}` not found", req.changeset),
            ))
        })?;
    let curr = guard
        .refs
        .get(&(req.repo.clone(), req.target_ref.clone()))
        .cloned();
    Ok((cand, curr))
}

fn fast_forward_land(
    state: &MockServerState,
    req: LandRequest,
    candidate: &StoredChangeset,
    new_ver: u64,
) -> Response {
    let Ok(mut guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock poisoned",
        );
    };
    guard.refs.insert(
        (req.repo.clone(), req.target_ref.clone()),
        RefRecord {
            repo: req.repo,
            name: req.target_ref,
            target: candidate.changeset.id,
            version: new_ver,
            updated_at_ms: candidate.changeset.timestamp_ms,
        },
    );
    Json(LandResponse::Landed {
        head: candidate.changeset.id,
        ref_version: new_ver,
        seq: candidate.seq,
    })
    .into_response()
}

async fn perform_land_merge(
    state: &MockServerState,
    req: LandRequest,
    candidate: StoredChangeset,
    curr_ref: RefRecord,
) -> Response {
    let (base_cs, ours_cs) = {
        let Ok(guard) = state.inner.lock() else {
            return api_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::Internal,
                "lock poisoned",
            );
        };
        let base = candidate
            .changeset
            .parents
            .first()
            .and_then(|id| guard.changesets.get(id))
            .cloned();
        let ours = guard.changesets.get(&curr_ref.target).cloned();
        (base, ours)
    };
    let (Some(base_cs), Some(ours_cs)) = (base_cs, ours_cs) else {
        return api_error_response(
            StatusCode::NOT_FOUND,
            ApiErrorCode::NotFound,
            "missing base or ours changeset for land merge",
        );
    };

    let (Ok(base_trees), Ok(ours_trees), Ok(theirs_trees)) = (
        collect_trees_map(&state.cas, base_cs.changeset.tree).await,
        collect_trees_map(&state.cas, ours_cs.changeset.tree).await,
        collect_trees_map(&state.cas, candidate.changeset.tree).await,
    ) else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "tree",
        );
    };
    let mut all_trees = base_trees.clone();
    all_trees.extend(ours_trees.clone());
    all_trees.extend(theirs_trees.clone());
    let blobs = collect_all_blobs(&state.cas, &all_trees).await;

    let base_snap = dvalin_core::MerkleTreeSnapshot {
        root: base_cs.changeset.tree,
        trees: base_trees,
        directory_hashes: BTreeMap::new(),
    };
    let ours_snap = dvalin_core::MerkleTreeSnapshot {
        root: ours_cs.changeset.tree,
        trees: ours_trees,
        directory_hashes: BTreeMap::new(),
    };
    let theirs_snap = dvalin_core::MerkleTreeSnapshot {
        root: candidate.changeset.tree,
        trees: theirs_trees,
        directory_hashes: BTreeMap::new(),
    };

    match merge_trees(&base_snap, &ours_snap, &theirs_snap, &blobs) {
        Ok(TreeMergeOutcome::Clean {
            snapshot,
            merged_blobs,
        }) => {
            finish_clean_merge_land(
                state,
                req,
                candidate,
                curr_ref,
                ours_cs,
                snapshot,
                merged_blobs,
            )
            .await
        }
        Ok(TreeMergeOutcome::Conflicts(conflicts)) => Json(LandResponse::Conflicts {
            current_head: curr_ref.target,
            conflicts: build_wire_conflicts(conflicts),
        })
        .into_response(),
        Err(err) => api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            err.to_string(),
        ),
    }
}

async fn finish_clean_merge_land(
    state: &MockServerState,
    req: LandRequest,
    candidate: StoredChangeset,
    curr_ref: RefRecord,
    ours_cs: StoredChangeset,
    snapshot: dvalin_core::MerkleTreeSnapshot,
    merged_blobs: BTreeMap<BlobId, Vec<u8>>,
) -> Response {
    for (_, data) in merged_blobs {
        let _ = state.cas.put_blob(&data).await;
    }
    for tree in snapshot.trees.values() {
        let _ = state.cas.put_tree(tree).await;
    }
    let Ok(mut guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock poisoned",
        );
    };
    let seq = WalSeq(guard.next_seq);
    guard.next_seq += 1;
    let Ok(merged_cs) = Changeset::from_body(ChangesetBody {
        repo: req.repo.clone(),
        parents: vec![ours_cs.changeset.id, candidate.changeset.id],
        tree: snapshot.root,
        author: req.author,
        timestamp_ms: 1_700_000_000_500,
        message: format!("land {}", candidate.changeset.id),
        deltas: Vec::new(),
        metadata: BTreeMap::new(),
    }) else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "invalid merge changeset",
        );
    };
    let head = merged_cs.id;
    guard.changesets.insert(
        head,
        StoredChangeset {
            seq,
            changeset: merged_cs,
        },
    );
    let new_ver = curr_ref.version + 1;
    guard.refs.insert(
        (req.repo.clone(), req.target_ref.clone()),
        RefRecord {
            repo: req.repo,
            name: req.target_ref,
            target: head,
            version: new_ver,
            updated_at_ms: 1_700_000_000_500,
        },
    );
    Json(LandResponse::Landed {
        head,
        ref_version: new_ver,
        seq,
    })
    .into_response()
}

fn build_wire_conflicts(conflicts: Vec<dvalin_core::TreeMergeConflict>) -> Vec<PathConflict> {
    conflicts
        .into_iter()
        .map(|c| PathConflict {
            path: c.path,
            kind: match c.kind {
                dvalin_core::TreeMergeConflictKind::TextContent => PathConflictKind::TextContent,
                dvalin_core::TreeMergeConflictKind::BinaryContent => {
                    PathConflictKind::BinaryContent
                }
                dvalin_core::TreeMergeConflictKind::AddAdd => PathConflictKind::AddAdd,
                dvalin_core::TreeMergeConflictKind::ModifyDelete => PathConflictKind::ModifyDelete,
                dvalin_core::TreeMergeConflictKind::FileDirectory => {
                    PathConflictKind::FileDirectory
                }
            },
            hunks: c
                .hunks
                .into_iter()
                .map(|h| MergeConflictHunk {
                    base_start_line: h.base_start_line,
                    base_lines: h.base_lines,
                    ours_lines: h.ours_lines,
                    theirs_lines: h.theirs_lines,
                })
                .collect(),
        })
        .collect()
}

async fn collect_all_blobs(
    cas: &LocalNvmeCas,
    trees: &BTreeMap<TreeId, Tree>,
) -> BTreeMap<BlobId, Vec<u8>> {
    let mut blobs = BTreeMap::new();
    for tree in trees.values() {
        for entry in tree.entries() {
            match entry.kind {
                EntryKind::Blob { id, .. } | EntryKind::Symlink { target: id } => {
                    if !blobs.contains_key(&id)
                        && let Ok(bytes) = cas.get_blob(&id).await
                    {
                        blobs.insert(id, bytes);
                    }
                }
                EntryKind::Tree { .. } => {}
            }
        }
    }
    blobs
}

async fn handle_merge(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<MergeRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Write) {
        return *resp;
    }
    let Ok(mut guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock poisoned",
        );
    };
    let Some(ours) = guard.changesets.get(&req.ours).cloned() else {
        return api_error_response(
            StatusCode::NOT_FOUND,
            ApiErrorCode::NotFound,
            "ours missing",
        );
    };
    let seq = WalSeq(guard.next_seq);
    guard.next_seq += 1;
    let Ok(cs) = Changeset::from_body(ChangesetBody {
        repo: req.repo,
        parents: vec![req.ours, req.theirs],
        tree: ours.changeset.tree,
        author: req.author,
        timestamp_ms: 1_700_000_001_000,
        message: req.message,
        deltas: Vec::new(),
        metadata: BTreeMap::new(),
    }) else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "cs",
        );
    };
    let merged_tree = cs.tree;
    guard.changesets.insert(
        cs.id,
        StoredChangeset {
            seq,
            changeset: cs.clone(),
        },
    );
    Json(MergeResponse::Clean {
        changeset: cs,
        seq,
        merged_tree,
    })
    .into_response()
}

async fn handle_rebase(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<RebaseRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Write) {
        return *resp;
    }
    let Ok(mut guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock poisoned",
        );
    };
    let Some(src) = guard.changesets.get(&req.source).cloned() else {
        return api_error_response(StatusCode::NOT_FOUND, ApiErrorCode::NotFound, "src missing");
    };
    let seq = WalSeq(guard.next_seq);
    guard.next_seq += 1;
    let Ok(cs) = Changeset::from_body(ChangesetBody {
        repo: req.repo,
        parents: vec![req.onto],
        tree: src.changeset.tree,
        author: req.author,
        timestamp_ms: 1_700_000_002_000,
        message: src.changeset.message,
        deltas: src.changeset.deltas,
        metadata: BTreeMap::new(),
    }) else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "cs",
        );
    };
    let merged_tree = cs.tree;
    guard.changesets.insert(
        cs.id,
        StoredChangeset {
            seq,
            changeset: cs.clone(),
        },
    );
    Json(MergeResponse::Clean {
        changeset: cs,
        seq,
        merged_tree,
    })
    .into_response()
}

async fn handle_query_read(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<ReadFileRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Read) {
        return *resp;
    }
    let cs = {
        let Ok(guard) = state.inner.lock() else {
            return api_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::Internal,
                "lock",
            );
        };
        guard.changesets.get(&req.changeset).cloned()
    };
    let Some(stored) = cs else {
        return api_error_response(
            StatusCode::NOT_FOUND,
            ApiErrorCode::NotFound,
            format!("changeset `{}` not found", req.changeset),
        );
    };

    let mut cur_tree_id = stored.changeset.tree;
    let segments: Vec<&str> = req.path.segments().collect();
    for (idx, &seg) in segments.iter().enumerate() {
        let Ok(tree) = state.cas.get_tree(&cur_tree_id).await else {
            return api_error_response(
                StatusCode::NOT_FOUND,
                ApiErrorCode::NotFound,
                "missing tree",
            );
        };
        let Some(entry) = tree.get(seg) else {
            return api_error_response(
                StatusCode::NOT_FOUND,
                ApiErrorCode::NotFound,
                format!("path `{}` not found", req.path),
            );
        };
        let is_last = idx + 1 == segments.len();
        match (is_last, entry.kind) {
            (false, EntryKind::Tree { id }) => cur_tree_id = id,
            (true, EntryKind::Blob { id, size }) => {
                let Ok(bytes) = state.cas.get_blob(&id).await else {
                    return api_error_response(
                        StatusCode::NOT_FOUND,
                        ApiErrorCode::NotFound,
                        "missing blob",
                    );
                };
                let start = usize::try_from(req.offset.unwrap_or(0))
                    .unwrap_or(bytes.len())
                    .min(bytes.len());
                let end = match req.limit_bytes {
                    Some(limit) => start
                        .saturating_add(usize::try_from(limit).unwrap_or(bytes.len()))
                        .min(bytes.len()),
                    None => bytes.len(),
                };
                let truncated = end < bytes.len();
                return Json(ReadFileResponse {
                    path: req.path,
                    blob_id: id,
                    mode: entry.mode,
                    total_size: size,
                    data: bytes[start..end].to_vec(),
                    truncated,
                })
                .into_response();
            }
            _ => {
                return api_error_response(
                    StatusCode::NOT_FOUND,
                    ApiErrorCode::NotFound,
                    format!("path `{}` is not a regular file", req.path),
                );
            }
        }
    }
    api_error_response(StatusCode::NOT_FOUND, ApiErrorCode::NotFound, "not found")
}

async fn handle_query_tree(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<ListTreeRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Read) {
        return *resp;
    }
    let cs = {
        let Ok(guard) = state.inner.lock() else {
            return api_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::Internal,
                "lock",
            );
        };
        guard.changesets.get(&req.changeset).cloned()
    };
    let Some(stored) = cs else {
        return api_error_response(StatusCode::NOT_FOUND, ApiErrorCode::NotFound, "missing cs");
    };

    let mut dir_tree_id = stored.changeset.tree;
    if let Some(dir) = &req.directory {
        for seg in dir.segments() {
            let Ok(tree) = state.cas.get_tree(&dir_tree_id).await else {
                return api_error_response(
                    StatusCode::NOT_FOUND,
                    ApiErrorCode::NotFound,
                    "missing tree",
                );
            };
            match tree.get(seg).map(|e| e.kind) {
                Some(EntryKind::Tree { id }) => dir_tree_id = id,
                _ => {
                    return api_error_response(
                        StatusCode::NOT_FOUND,
                        ApiErrorCode::NotFound,
                        format!("directory `{dir}` not found"),
                    );
                }
            }
        }
    }

    let mut entries = Vec::new();
    let mut stack = vec![(dir_tree_id, req.directory.clone())];
    while let Some((tid, prefix)) = stack.pop() {
        let Ok(tree) = state.cas.get_tree(&tid).await else {
            return api_error_response(
                StatusCode::NOT_FOUND,
                ApiErrorCode::NotFound,
                "missing tree",
            );
        };
        for item in tree.entries() {
            let Ok(child_path) = (match &prefix {
                None => CanonicalPath::parse(&item.name),
                Some(p) => p.join_segment(&item.name),
            }) else {
                continue;
            };
            entries.push(TreeListingItem {
                path: child_path.clone(),
                mode: item.mode,
                kind: item.kind,
            });
            if req.recursive
                && let EntryKind::Tree { id } = item.kind
            {
                stack.push((id, Some(child_path)));
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Json(ListTreeResponse {
        tree_id: dir_tree_id,
        entries,
    })
    .into_response()
}

async fn handle_query_diff(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<DiffChangesetsRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Read) {
        return *resp;
    }
    let (base_cs, target_cs) = {
        let Ok(guard) = state.inner.lock() else {
            return api_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::Internal,
                "lock",
            );
        };
        (
            guard.changesets.get(&req.base).cloned(),
            guard.changesets.get(&req.target).cloned(),
        )
    };
    let (Some(base_cs), Some(target_cs)) = (base_cs, target_cs) else {
        return api_error_response(
            StatusCode::NOT_FOUND,
            ApiErrorCode::NotFound,
            "changeset not found",
        );
    };
    let Ok(base_map) = collect_trees_map(&state.cas, base_cs.changeset.tree).await else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "tree",
        );
    };
    let Ok(target_map) = collect_trees_map(&state.cas, target_cs.changeset.tree).await else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "tree",
        );
    };
    let Ok(mut deltas) = diff_trees(
        Some(&base_cs.changeset.tree),
        Some(&target_cs.changeset.tree),
        &base_map,
        &target_map,
    ) else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "diff",
        );
    };
    if let Some(prefix) = &req.path_prefix {
        deltas.retain(|d| d.path.starts_with_prefix(prefix));
    }
    Json(DiffChangesetsResponse {
        base_tree: base_cs.changeset.tree,
        target_tree: target_cs.changeset.tree,
        deltas,
    })
    .into_response()
}

async fn handle_query_history(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<LogHistoryRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Read) {
        return *resp;
    }
    let Ok(guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock",
        );
    };
    let mut out = Vec::new();
    let mut cursor = Some(req.head);
    while let Some(id) = cursor {
        if out.len() >= req.limit {
            break;
        }
        let Some(stored) = guard.changesets.get(&id) else {
            return api_error_response(
                StatusCode::NOT_FOUND,
                ApiErrorCode::NotFound,
                "head missing",
            );
        };
        cursor = stored.changeset.parents.first().copied();
        out.push(stored.clone());
    }
    Json(LogHistoryResponse { changesets: out }).into_response()
}

async fn handle_query_blame(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<BlamePathRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Read) {
        return *resp;
    }
    let Ok(guard) = state.inner.lock() else {
        return api_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "lock",
        );
    };
    let mut entries = Vec::new();
    let mut cursor = Some(req.head);
    while let Some(id) = cursor {
        if entries.len() >= req.limit {
            break;
        }
        let Some(stored) = guard.changesets.get(&id) else {
            return api_error_response(
                StatusCode::NOT_FOUND,
                ApiErrorCode::NotFound,
                "head missing",
            );
        };
        for delta in &stored.changeset.deltas {
            if delta.path == req.path {
                entries.push(BlameEntry {
                    seq: stored.seq,
                    changeset_id: stored.changeset.id,
                    author: stored.changeset.author.clone(),
                    timestamp_ms: stored.changeset.timestamp_ms,
                    kind: delta.kind,
                    message: stored.changeset.message.clone(),
                });
            }
        }
        cursor = stored.changeset.parents.first().copied();
    }
    Json(BlamePathResponse { entries }).into_response()
}

async fn handle_query_affected(
    State(state): State<MockServerState>,
    headers: HeaderMap,
    Json(req): Json<AffectedPathsRequest>,
) -> Response {
    if let Err(resp) = authorize(&state, &headers, &req.repo, Permission::Read) {
        return *resp;
    }
    let (base_cs, cand_cs) = {
        let Ok(guard) = state.inner.lock() else {
            return api_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::Internal,
                "lock",
            );
        };
        (
            req.base.and_then(|id| guard.changesets.get(&id).cloned()),
            guard.changesets.get(&req.candidate).cloned(),
        )
    };
    let Some(cand_cs) = cand_cs else {
        return api_error_response(
            StatusCode::NOT_FOUND,
            ApiErrorCode::NotFound,
            "candidate missing",
        );
    };
    let base_tree = base_cs.as_ref().map(|c| c.changeset.tree);
    let base_map = match base_tree {
        Some(t) => collect_trees_map(&state.cas, t).await.unwrap_or_default(),
        None => BTreeMap::new(),
    };
    let cand_map = collect_trees_map(&state.cas, cand_cs.changeset.tree)
        .await
        .unwrap_or_default();
    let deltas = diff_trees(
        base_tree.as_ref(),
        Some(&cand_cs.changeset.tree),
        &base_map,
        &cand_map,
    )
    .unwrap_or_default();
    let subtrees = affected_subtrees(
        base_tree.as_ref(),
        Some(&cand_cs.changeset.tree),
        &base_map,
        &cand_map,
    )
    .unwrap_or_default()
    .into_iter()
    .map(|s| AffectedSubtree {
        directory: s.directory,
        old_tree: s.old_tree,
        new_tree: s.new_tree,
    })
    .collect();
    Json(AffectedPathsResponse { deltas, subtrees }).into_response()
}

async fn start_mock_server()
-> Result<(String, MockServerState, tempfile::TempDir), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path().join("server-cas")))?;
    let state = MockServerState::new(cas);

    let app = Router::new()
        .route("/v1/health", get(handle_health))
        .route("/v1/cas/has-many", post(handle_has_many))
        .route("/v1/cas/put-batch", post(handle_put_batch))
        .route("/v1/cas/get-batch", post(handle_get_batch))
        .route("/v1/refs/{repo}", get(handle_list_refs))
        .route(
            "/v1/changesets/{repo}/{changeset_id}",
            get(handle_get_changeset),
        )
        .route("/v1/vcs/commit", post(handle_commit))
        .route("/v1/vcs/merge", post(handle_merge))
        .route("/v1/vcs/rebase", post(handle_rebase))
        .route("/v1/vcs/land", post(handle_land))
        .route("/v1/query/read", post(handle_query_read))
        .route("/v1/query/tree", post(handle_query_tree))
        .route("/v1/query/diff", post(handle_query_diff))
        .route("/v1/query/history", post(handle_query_history))
        .route("/v1/query/blame", post(handle_query_blame))
        .route("/v1/query/affected", post(handle_query_affected))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok((format!("http://{addr}"), state, dir))
}

async fn seed_initial_repo(
    state: &MockServerState,
    repo: &RepoId,
) -> Result<(ChangesetId, TreeId), Box<dyn std::error::Error>> {
    let b_readme = state.cas.put_blob(b"# Dvalin\nhello world\n").await?;
    let b_lib = state.cas.put_blob(b"line1\nline2\nline3\n").await?;
    let b_script = state.cas.put_blob(b"#!/bin/sh\necho hi\n").await?;
    let b_guide = state.cas.put_blob(b"guide content\n").await?;

    let snap = build_merkle_tree([
        LeafEntry::new(
            CanonicalPath::parse("README.md")?,
            FileMode::Regular,
            LeafKind::Blob {
                id: b_readme,
                size: 21,
            },
        )?,
        LeafEntry::new(
            CanonicalPath::parse("crates/app/src/lib.rs")?,
            FileMode::Regular,
            LeafKind::Blob {
                id: b_lib,
                size: 18,
            },
        )?,
        LeafEntry::new(
            CanonicalPath::parse("crates/app/run.sh")?,
            FileMode::Executable,
            LeafKind::Blob {
                id: b_script,
                size: 18,
            },
        )?,
        LeafEntry::new(
            CanonicalPath::parse("docs/guide.md")?,
            FileMode::Regular,
            LeafKind::Blob {
                id: b_guide,
                size: 14,
            },
        )?,
    ])?;

    for tree in snap.trees.values() {
        let _ = state.cas.put_tree(tree).await?;
    }

    let cs = Changeset::from_body(ChangesetBody {
        repo: repo.clone(),
        parents: Vec::new(),
        tree: snap.root,
        author: ActorId::parse("user:seed")?,
        timestamp_ms: 1_700_000_000_000,
        message: "initial seed".to_owned(),
        deltas: vec![
            PathDelta {
                path: CanonicalPath::parse("README.md")?,
                kind: DeltaKind::Added,
            },
            PathDelta {
                path: CanonicalPath::parse("crates/app/run.sh")?,
                kind: DeltaKind::Added,
            },
            PathDelta {
                path: CanonicalPath::parse("crates/app/src/lib.rs")?,
                kind: DeltaKind::Added,
            },
            PathDelta {
                path: CanonicalPath::parse("docs/guide.md")?,
                kind: DeltaKind::Added,
            },
        ],
        metadata: BTreeMap::new(),
    })?;

    let cs_id = cs.id;
    let main_ref = RefName::parse("refs/heads/main")?;
    {
        let mut guard = state.inner.lock().map_err(|_| "poisoned mock lock")?;
        let seq = WalSeq(guard.next_seq);
        guard.next_seq += 1;
        guard
            .changesets
            .insert(cs_id, StoredChangeset { seq, changeset: cs });
    }
    state.set_ref(repo.clone(), main_ref, cs_id, 1)?;
    Ok((cs_id, snap.root))
}

async fn seed_child_commit(
    state: &MockServerState,
    repo: &RepoId,
    parent: ChangesetId,
    lib_contents: &[u8],
    message: &str,
) -> Result<ChangesetId, Box<dyn std::error::Error>> {
    let parent_tree_id = {
        let guard = state.inner.lock().map_err(|_| "poisoned lock")?;
        guard
            .changesets
            .get(&parent)
            .ok_or("missing parent")?
            .changeset
            .tree
    };
    let all_trees = collect_trees_map(&state.cas, parent_tree_id).await?;
    let snap_old = dvalin_core::MerkleTreeSnapshot {
        root: parent_tree_id,
        trees: all_trees,
        directory_hashes: BTreeMap::new(),
    };
    let mut leaves = snap_old.flatten()?;
    let new_blob = state.cas.put_blob(lib_contents).await?;
    let lib_path = CanonicalPath::parse("crates/app/src/lib.rs")?;
    leaves.insert(
        lib_path.clone(),
        LeafEntry::new(
            lib_path.clone(),
            FileMode::Regular,
            LeafKind::Blob {
                id: new_blob,
                size: u64::try_from(lib_contents.len())?,
            },
        )?,
    );
    let snap_new = build_merkle_tree(leaves.into_values())?;
    for tree in snap_new.trees.values() {
        let _ = state.cas.put_tree(tree).await?;
    }
    let cs = Changeset::from_body(ChangesetBody {
        repo: repo.clone(),
        parents: vec![parent],
        tree: snap_new.root,
        author: ActorId::parse("user:concurrent")?,
        timestamp_ms: 1_700_000_000_123,
        message: message.to_owned(),
        deltas: vec![PathDelta {
            path: lib_path,
            kind: DeltaKind::Modified,
        }],
        metadata: BTreeMap::new(),
    })?;
    let cs_id = cs.id;
    let mut guard = state.inner.lock().map_err(|_| "poisoned lock")?;
    let seq = WalSeq(guard.next_seq);
    guard.next_seq += 1;
    guard
        .changesets
        .insert(cs_id, StoredChangeset { seq, changeset: cs });
    Ok(cs_id)
}

#[tokio::test]
async fn full_cli_workflow_json_ndjson_human_and_conflicts() -> TestResult {
    let (server_url, server_state, _server_dir) = start_mock_server().await?;
    let repo = RepoId::parse("dvalin")?;
    let (cs1, _) = seed_initial_repo(&server_state, &repo).await?;

    let client_dir = tempfile::tempdir()?;
    let cwd = client_dir.path();
    let app = CliApp::new(Some(cwd.to_path_buf()));

    let token = setup_auth_and_init(&app, cwd, &server_url, &server_state).await?;
    let ws_path = verify_sparse_checkout_status_and_diff(&app, cwd, cs1).await?;
    let cs2 = verify_commit_and_clean_land(&app, &ws_path).await?;
    let cs_theirs = verify_conflict_land_modes(&app, &server_state, &repo, cs1, cs2).await?;
    let cs_upstream = verify_sync_and_workspaces(&app, &server_state, &repo, cs2, &ws_path).await?;

    verify_checkout_free_queries(&server_url, &token, cs1, cs2, cs_upstream).await?;
    verify_direct_client_routes(&server_url, &token, &repo, cs1, cs2, cs_theirs).await?;
    Ok(())
}

async fn setup_auth_and_init(
    app: &CliApp,
    cwd: &std::path::Path,
    server_url: &str,
    server_state: &MockServerState,
) -> Result<String, Box<dyn std::error::Error>> {
    let key_path = cwd.join("keys/agent.key");
    let key_str = key_path.to_str().ok_or("utf8")?;
    let keygen_exec = app
        .run_args(["dvalin", "--json", "auth", "keygen", "--out", key_str])
        .await?;
    assert_eq!(keygen_exec.exit_code, CliExitCode::Success);
    let keygen_env: CliJsonEnvelope<dvalin_cli::AuthKeygenOutput> =
        serde_json::from_str(keygen_exec.stdout.trim())?;
    assert!(keygen_env.ok);
    let keygen_data = keygen_env.data.ok_or("missing keygen data")?;

    let pubkey_exec = app
        .run_args(["dvalin", "auth", "pubkey", "--key", key_str])
        .await?;
    assert_eq!(pubkey_exec.exit_code, CliExitCode::Success);
    assert_eq!(pubkey_exec.stdout.trim(), keygen_data.public_key.to_hex());

    let token_exec = app
        .run_args([
            "dvalin",
            "--json",
            "auth",
            "token-sign",
            "--key",
            key_str,
            "--repo",
            "dvalin",
            "--subject",
            "agent:lane-b",
            "--permission",
            "read",
            "--permission",
            "write",
            "--permission",
            "land",
        ])
        .await?;
    assert_eq!(token_exec.exit_code, CliExitCode::Success);
    let token_env: CliJsonEnvelope<dvalin_cli::AuthTokenSignOutput> =
        serde_json::from_str(token_exec.stdout.trim())?;
    let token_data = token_env.data.ok_or("missing token data")?;
    let signing_key = dvalin_cli::load_signing_key(&key_path)?;
    verify_capability_token(&token_data.signed_token, &signing_key.verifying_key())?;
    server_state.set_trusted_issuer(signing_key.verifying_key())?;

    let init_exec = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            &token_data.token,
            "init",
            "--repo",
            "dvalin",
            "--actor",
            "agent:lane-b",
            "--branch",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(init_exec.exit_code, CliExitCode::Success);
    let cfg = WorkspaceConfig::load(&config_file_path(cwd))?;
    assert_eq!(cfg.server_url.as_deref(), Some(server_url));
    assert_eq!(cfg.token.as_deref(), Some(token_data.token.as_str()));
    Ok(token_data.token)
}

async fn verify_sparse_checkout_status_and_diff(
    app: &CliApp,
    cwd: &std::path::Path,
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
            "ws-sparse",
        ])
        .await?;
    assert_eq!(co_exec.exit_code, CliExitCode::Success);
    let ndjson_events: Vec<NdjsonEvent> = co_exec
        .stdout
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        ndjson_events
            .iter()
            .any(|ev| matches!(ev, NdjsonEvent::Progress { phase, .. } if phase == "cas_sync"))
    );
    assert!(ndjson_events.iter().any(|ev| matches!(
        ev,
        NdjsonEvent::WorkspaceMaterialized {
            base_changeset,
            ..
        } if *base_changeset == cs1
    )));
    assert!(matches!(
        ndjson_events.last(),
        Some(NdjsonEvent::Finished {
            exit_code: CliExitCode::Success,
            error: None
        })
    ));

    let ws_path = cwd.join(".dvalin/workspaces/ws-sparse");
    assert!(ws_path.join("crates/app/src/lib.rs").is_file());
    assert!(ws_path.join("crates/app/run.sh").is_file());
    assert!(!ws_path.join("README.md").exists());
    assert!(!ws_path.join("docs").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(ws_path.join("crates/app/run.sh"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }

    let clean_status = app.run_args(["dvalin", "--json", "status"]).await?;
    assert_eq!(clean_status.exit_code, CliExitCode::Success);
    let status_env: CliJsonEnvelope<dvalin_core::WorkspaceStatus> =
        serde_json::from_str(clean_status.stdout.trim())?;
    assert_eq!(status_env.data.ok_or("missing status")?.dirty.len(), 0);

    fs::write(
        ws_path.join("crates/app/src/lib.rs"),
        b"line1\nline2-ours\nline3\n",
    )?;
    fs::write(
        ws_path.join("crates/app/src/extra.rs"),
        b"pub fn extra() {}\n",
    )?;

    let dirty_status = app.run_args(["dvalin", "--json", "status"]).await?;
    let dirty_env: CliJsonEnvelope<dvalin_core::WorkspaceStatus> =
        serde_json::from_str(dirty_status.stdout.trim())?;
    assert_eq!(dirty_env.data.ok_or("missing dirty")?.dirty.len(), 2);

    let diff_exec = app.run_args(["dvalin", "--json", "diff"]).await?;
    assert_eq!(diff_exec.exit_code, CliExitCode::Success);
    let diff_env: CliJsonEnvelope<dvalin_cli::DiffOutput> =
        serde_json::from_str(diff_exec.stdout.trim())?;
    let dvalin_cli::DiffOutput::Local(local_diff) = diff_env.data.ok_or("missing diff")? else {
        return Err("expected local diff".into());
    };
    assert_eq!(local_diff.entries.len(), 2);
    assert!(local_diff.entries[0].after_blob_id.is_some());

    let diff_human = app.run_args(["dvalin", "diff"]).await?;
    assert_eq!(diff_human.exit_code, CliExitCode::Success);
    assert!(diff_human.stdout.contains("crates/app/src/lib.rs"));
    Ok(ws_path)
}

async fn verify_commit_and_clean_land(
    app: &CliApp,
    _ws_path: &std::path::Path,
) -> Result<ChangesetId, Box<dyn std::error::Error>> {
    let commit_exec = app
        .run_args([
            "dvalin",
            "--ndjson",
            "commit",
            "-m",
            "update app and add extra",
        ])
        .await?;
    assert_eq!(commit_exec.exit_code, CliExitCode::Success);
    let commit_events: Vec<NdjsonEvent> = commit_exec
        .stdout
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    let cs2 = commit_events
        .iter()
        .find_map(|ev| match ev {
            NdjsonEvent::ChangesetCommitted { changeset_id, .. } => Some(*changeset_id),
            _ => None,
        })
        .ok_or("missing ChangesetCommitted event")?;

    let post_status = app.run_args(["dvalin", "--json", "status"]).await?;
    let post_env: CliJsonEnvelope<dvalin_core::WorkspaceStatus> =
        serde_json::from_str(post_status.stdout.trim())?;
    assert_eq!(post_env.data.ok_or("missing status")?.dirty.len(), 0);

    let land_ok = app
        .run_args([
            "dvalin",
            "--json",
            "land",
            "--changeset",
            &cs2.to_hex(),
            "--target-ref",
            "refs/heads/release",
        ])
        .await?;
    assert_eq!(land_ok.exit_code, CliExitCode::Success);
    let land_env: CliJsonEnvelope<dvalin_cli::LandOutput> =
        serde_json::from_str(land_ok.stdout.trim())?;
    assert_eq!(land_env.data.ok_or("missing land")?.head, cs2);
    Ok(cs2)
}

async fn verify_conflict_land_modes(
    app: &CliApp,
    server_state: &MockServerState,
    repo: &RepoId,
    cs1: ChangesetId,
    cs2: ChangesetId,
) -> Result<ChangesetId, Box<dyn std::error::Error>> {
    let cs_theirs = seed_child_commit(
        server_state,
        repo,
        cs1,
        b"line1\nline2-theirs\nline3\n",
        "theirs",
    )
    .await?;
    let cs_hex = cs_theirs.to_hex();

    let land_conflict_json = app
        .run_args([
            "dvalin",
            "--json",
            "land",
            "--changeset",
            &cs_hex,
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(land_conflict_json.exit_code, CliExitCode::Conflict);
    assert_eq!(land_conflict_json.exit_code.code(), 3);
    let err_env: CliJsonEnvelope<serde_json::Value> =
        serde_json::from_str(land_conflict_json.stdout.trim())?;
    assert!(!err_env.ok);
    let api_err = err_env.error.ok_or("missing conflict ApiError")?;
    assert_eq!(api_err.code, ApiErrorCode::Conflict);
    let detail_json = api_err.detail.ok_or("missing structured conflict detail")?;
    let detail: ConflictDetail = serde_json::from_str(&detail_json)?;
    assert_eq!(detail.head, cs2);
    assert_eq!(detail.conflicts.len(), 1);
    assert_eq!(detail.conflicts[0].kind, PathConflictKind::TextContent);
    assert_ne!(detail.conflicts[0].hunks.len(), 0);

    let land_conflict_ndjson = app
        .run_args([
            "dvalin",
            "--ndjson",
            "land",
            "--changeset",
            &cs_hex,
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(land_conflict_ndjson.exit_code, CliExitCode::Conflict);
    let conflict_events: Vec<NdjsonEvent> = land_conflict_ndjson
        .stdout
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(matches!(
        conflict_events.last(),
        Some(NdjsonEvent::Finished {
            exit_code: CliExitCode::Conflict,
            error: Some(_)
        })
    ));

    let land_conflict_human = app
        .run_args([
            "dvalin",
            "land",
            "--changeset",
            &cs_hex,
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(land_conflict_human.exit_code, CliExitCode::Conflict);
    assert!(
        land_conflict_human
            .stderr
            .contains("CONFLICT (text_content): crates/app/src/lib.rs")
    );
    Ok(cs_theirs)
}

async fn verify_sync_and_workspaces(
    app: &CliApp,
    server_state: &MockServerState,
    repo: &RepoId,
    cs2: ChangesetId,
    ws_path: &std::path::Path,
) -> Result<ChangesetId, Box<dyn std::error::Error>> {
    let cs_upstream = seed_child_commit(
        server_state,
        repo,
        cs2,
        b"line1\nline2-upstream\nline3\n",
        "upstream",
    )
    .await?;
    server_state.set_ref(
        repo.clone(),
        RefName::parse("refs/heads/main")?,
        cs_upstream,
        3,
    )?;

    let sync_exec = app.run_args(["dvalin", "--json", "sync"]).await?;
    assert_eq!(sync_exec.exit_code, CliExitCode::Success);
    let sync_env: CliJsonEnvelope<dvalin_cli::SyncOutput> =
        serde_json::from_str(sync_exec.stdout.trim())?;
    let sync_data = sync_env.data.ok_or("missing sync data")?;
    assert!(sync_data.updated);
    assert_eq!(sync_data.head_changeset, cs_upstream);
    assert_eq!(
        fs::read_to_string(ws_path.join("crates/app/src/lib.rs"))?,
        "line1\nline2-upstream\nline3\n"
    );

    let sync_noop = app.run_args(["dvalin", "--json", "sync"]).await?;
    let sync_noop_env: CliJsonEnvelope<dvalin_cli::SyncOutput> =
        serde_json::from_str(sync_noop.stdout.trim())?;
    assert!(!sync_noop_env.data.ok_or("missing sync")?.updated);

    let ws_create = app
        .run_args(["dvalin", "--json", "workspace", "create", "ws-second"])
        .await?;
    assert_eq!(ws_create.exit_code, CliExitCode::Success);

    let ws_list = app
        .run_args(["dvalin", "--json", "workspace", "list"])
        .await?;
    assert_eq!(ws_list.exit_code, CliExitCode::Success);
    let list_env: CliJsonEnvelope<dvalin_cli::WorkspaceListOutput> =
        serde_json::from_str(ws_list.stdout.trim())?;
    assert_eq!(list_env.data.ok_or("missing list")?.workspaces.len(), 2);

    let ws_prune_inactive = app
        .run_args(["dvalin", "--json", "workspace", "prune"])
        .await?;
    assert_eq!(ws_prune_inactive.exit_code, CliExitCode::Success);
    let prune_env: CliJsonEnvelope<dvalin_cli::WorkspacePruneOutput> =
        serde_json::from_str(ws_prune_inactive.stdout.trim())?;
    let prune_data = prune_env.data.ok_or("missing prune")?;
    assert_eq!(prune_data.pruned.len(), 1);
    assert_eq!(prune_data.pruned[0].as_str(), "ws-second");
    assert_eq!(prune_data.kept.len(), 1);
    assert_eq!(prune_data.kept[0].as_str(), "ws-sparse");

    let ws_prune_all = app
        .run_args(["dvalin", "--json", "workspace", "prune", "--all"])
        .await?;
    assert_eq!(ws_prune_all.exit_code, CliExitCode::Success);
    Ok(cs_upstream)
}

async fn verify_checkout_free_queries(
    server_url: &str,
    token: &str,
    cs1: ChangesetId,
    cs2: ChangesetId,
    cs_upstream: ChangesetId,
) -> TestResult {
    let fresh_dir = tempfile::tempdir()?;
    let query_app = CliApp::new(Some(fresh_dir.path().to_path_buf()));
    verify_query_read_and_tree(&query_app, server_url, token, cs2).await?;
    verify_query_diff_history_blame_affected(&query_app, server_url, token, cs1, cs2, cs_upstream)
        .await?;
    assert!(!fresh_dir.path().join(".dvalin").exists());
    Ok(())
}

async fn verify_query_read_and_tree(
    query_app: &CliApp,
    server_url: &str,
    token: &str,
    cs2: ChangesetId,
) -> TestResult {
    let cs2_hex = cs2.to_hex();
    let q_read = query_app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            token,
            "query",
            "read",
            "--repo",
            "dvalin",
            "--changeset",
            &cs2_hex,
            "--path",
            "README.md",
        ])
        .await?;
    assert_eq!(q_read.exit_code, CliExitCode::Success);
    let read_env: CliJsonEnvelope<ReadFileResponse> = serde_json::from_str(q_read.stdout.trim())?;
    assert_eq!(
        read_env.data.ok_or("missing read")?.data,
        b"# Dvalin\nhello world\n"
    );

    let q_tree = query_app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            token,
            "query",
            "tree",
            "--repo",
            "dvalin",
            "--changeset",
            &cs2_hex,
            "--recursive",
        ])
        .await?;
    assert_eq!(q_tree.exit_code, CliExitCode::Success);
    let tree_env: CliJsonEnvelope<ListTreeResponse> = serde_json::from_str(q_tree.stdout.trim())?;
    assert!(
        tree_env
            .data
            .ok_or("missing tree")?
            .entries
            .iter()
            .any(|item| item.path.as_str() == "crates/app/src/extra.rs")
    );
    Ok(())
}

async fn verify_query_diff_history_blame_affected(
    query_app: &CliApp,
    server_url: &str,
    token: &str,
    cs1: ChangesetId,
    cs2: ChangesetId,
    cs_upstream: ChangesetId,
) -> TestResult {
    let cs1_hex = cs1.to_hex();
    let cs2_hex = cs2.to_hex();
    let up_hex = cs_upstream.to_hex();

    let q_diff = query_app
        .run_args([
            "dvalin", "--json", "--server", server_url, "--token", token, "query", "diff",
            "--repo", "dvalin", "--base", &cs1_hex, "--target", &cs2_hex,
        ])
        .await?;
    assert_eq!(q_diff.exit_code, CliExitCode::Success);
    let q_diff_env: CliJsonEnvelope<DiffChangesetsResponse> =
        serde_json::from_str(q_diff.stdout.trim())?;
    assert_eq!(q_diff_env.data.ok_or("missing q_diff")?.deltas.len(), 2);

    let q_history = query_app
        .run_args([
            "dvalin", "--json", "--server", server_url, "--token", token, "query", "history",
            "--repo", "dvalin", "--head", &up_hex, "--limit", "10",
        ])
        .await?;
    assert_eq!(q_history.exit_code, CliExitCode::Success);
    let hist_env: CliJsonEnvelope<LogHistoryResponse> =
        serde_json::from_str(q_history.stdout.trim())?;
    assert_eq!(hist_env.data.ok_or("missing hist")?.changesets.len(), 3);

    let q_blame = query_app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            token,
            "query",
            "blame",
            "--repo",
            "dvalin",
            "--head",
            &up_hex,
            "--path",
            "crates/app/src/lib.rs",
        ])
        .await?;
    assert_eq!(q_blame.exit_code, CliExitCode::Success);
    let blame_env: CliJsonEnvelope<BlamePathResponse> =
        serde_json::from_str(q_blame.stdout.trim())?;
    assert_eq!(blame_env.data.ok_or("missing blame")?.entries.len(), 3);

    let q_affected = query_app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            token,
            "query",
            "affected",
            "--repo",
            "dvalin",
            "--base",
            &cs1_hex,
            "--candidate",
            &cs2_hex,
        ])
        .await?;
    assert_eq!(q_affected.exit_code, CliExitCode::Success);
    let aff_env: CliJsonEnvelope<AffectedPathsResponse> =
        serde_json::from_str(q_affected.stdout.trim())?;
    let aff_data = aff_env.data.ok_or("missing affected")?;
    assert_eq!(aff_data.deltas.len(), 2);
    assert_ne!(aff_data.subtrees.len(), 0);
    Ok(())
}

async fn verify_direct_client_routes(
    server_url: &str,
    token: &str,
    repo: &RepoId,
    cs1: ChangesetId,
    cs2: ChangesetId,
    cs_theirs: ChangesetId,
) -> TestResult {
    let direct_client =
        DvalinClient::new(DvalinClientConfig::new(server_url).with_token(Some(token.to_owned())))?;
    direct_client.health().await?;
    let merge_resp = direct_client
        .merge(&MergeRequest {
            repo: repo.clone(),
            base: Some(cs1),
            ours: cs2,
            theirs: cs_theirs,
            author: ActorId::parse("agent:lane-b")?,
            message: "merge".to_owned(),
            target_ref: None,
        })
        .await?;
    assert!(matches!(merge_resp, MergeResponse::Clean { .. }));
    let rebase_resp = direct_client
        .rebase(&RebaseRequest {
            repo: repo.clone(),
            source: cs_theirs,
            onto: cs2,
            author: ActorId::parse("agent:lane-b")?,
        })
        .await?;
    assert!(matches!(rebase_resp, MergeResponse::Clean { .. }));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exit_codes_auth_denied_not_found_and_real_binary_process() -> TestResult {
    let (server_url, server_state, _server_dir) = start_mock_server().await?;
    let repo = RepoId::parse("dvalin")?;
    let (cs1, _) = seed_initial_repo(&server_state, &repo).await?;

    let work_dir = tempfile::tempdir()?;
    let cwd = work_dir.path();
    let app = CliApp::new(Some(cwd.to_path_buf()));

    let key_path = cwd.join("ro.key");
    let pub_key = dvalin_cli::generate_keypair_file(&key_path)?;
    let signing_key = dvalin_cli::load_signing_key(&key_path)?;
    server_state.set_trusted_issuer(signing_key.verifying_key())?;

    let ro_token_exec = app
        .run_args([
            "dvalin",
            "--json",
            "auth",
            "token-sign",
            "--key",
            key_path.to_str().ok_or("utf8")?,
            "--repo",
            "dvalin",
            "--subject",
            "agent:reader",
            "--subject-pubkey",
            &pub_key.to_hex(),
            "--permission",
            "read",
        ])
        .await?;
    let ro_env: CliJsonEnvelope<dvalin_cli::AuthTokenSignOutput> =
        serde_json::from_str(ro_token_exec.stdout.trim())?;
    let ro_token = ro_env.data.ok_or("missing ro token")?.token;

    let unauth_exec = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            &server_url,
            "query",
            "read",
            "--repo",
            "dvalin",
            "--changeset",
            &cs1.to_hex(),
            "--path",
            "README.md",
        ])
        .await?;
    assert_eq!(unauth_exec.exit_code, CliExitCode::AuthDenied);
    assert_eq!(unauth_exec.exit_code.code(), 4);

    let forbidden_exec = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            &server_url,
            "--token",
            &ro_token,
            "land",
            "--repo",
            "dvalin",
            "--actor",
            "agent:reader",
            "--changeset",
            &cs1.to_hex(),
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(forbidden_exec.exit_code, CliExitCode::AuthDenied);
    assert_eq!(forbidden_exec.exit_code.code(), 4);

    let missing_cs = ChangesetId::hash_canonical(b"does-not-exist");
    let not_found_exec = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            &server_url,
            "--token",
            &ro_token,
            "query",
            "read",
            "--repo",
            "dvalin",
            "--changeset",
            &missing_cs.to_hex(),
            "--path",
            "README.md",
        ])
        .await?;
    assert_eq!(not_found_exec.exit_code, CliExitCode::NotFound);
    assert_eq!(not_found_exec.exit_code.code(), 5);

    let local_not_found = app.run_args(["dvalin", "--json", "status"]).await?;
    assert_eq!(local_not_found.exit_code, CliExitCode::NotFound);

    verify_binary_exit_codes(&server_url, &ro_token, cs1, missing_cs).await
}

async fn verify_binary_exit_codes(
    server_url: &str,
    ro_token: &str,
    cs1: ChangesetId,
    missing_cs: ChangesetId,
) -> TestResult {
    let bin_path = env!("CARGO_BIN_EXE_dvalin");
    let ok_out = tokio::process::Command::new(bin_path)
        .env("DVALIN_TOKEN", ro_token)
        .args([
            "--json",
            "--server",
            server_url,
            "query",
            "read",
            "--repo",
            "dvalin",
            "--changeset",
            &cs1.to_hex(),
            "--path",
            "README.md",
        ])
        .output()
        .await?;
    assert_eq!(ok_out.status.code(), Some(0));
    let bin_env: CliJsonEnvelope<ReadFileResponse> = serde_json::from_slice(&ok_out.stdout)?;
    assert!(bin_env.ok);

    let auth_out = tokio::process::Command::new(bin_path)
        .env("DVALIN_TOKEN", ro_token)
        .args([
            "--json",
            "--server",
            server_url,
            "land",
            "--repo",
            "dvalin",
            "--actor",
            "agent:reader",
            "--changeset",
            &cs1.to_hex(),
            "--target-ref",
            "refs/heads/main",
        ])
        .output()
        .await?;
    assert_eq!(auth_out.status.code(), Some(4));

    let nf_out = tokio::process::Command::new(bin_path)
        .env("DVALIN_TOKEN", ro_token)
        .args([
            "--json",
            "--server",
            server_url,
            "query",
            "read",
            "--repo",
            "dvalin",
            "--changeset",
            &missing_cs.to_hex(),
            "--path",
            "README.md",
        ])
        .output()
        .await?;
    assert_eq!(nf_out.status.code(), Some(5));

    let invalid_out = tokio::process::Command::new(bin_path)
        .args(["--json", "--ndjson", "status"])
        .output()
        .await?;
    assert_eq!(invalid_out.status.code(), Some(2));
    Ok(())
}

async fn mint_demo_token(
    app: &CliApp,
    cwd: &std::path::Path,
    server_state: &MockServerState,
) -> Result<String, Box<dyn std::error::Error>> {
    let key_path = cwd.join("dev.key");
    let _ = dvalin_cli::generate_keypair_file(&key_path)?;
    let signing_key = dvalin_cli::load_signing_key(&key_path)?;
    server_state.set_trusted_issuer(signing_key.verifying_key())?;

    let token_exec = app
        .run_args([
            "dvalin",
            "--json",
            "auth",
            "token-sign",
            "--key",
            key_path.to_str().ok_or("utf8")?,
            "--repo",
            "demo",
            "--subject",
            "human:alice",
            "--permission",
            "read",
            "--permission",
            "write",
            "--permission",
            "land",
        ])
        .await?;
    assert_eq!(token_exec.exit_code, CliExitCode::Success);
    let token_env: CliJsonEnvelope<dvalin_cli::AuthTokenSignOutput> =
        serde_json::from_str(token_exec.stdout.trim())?;
    Ok(token_env.data.ok_or("missing token")?.token)
}

async fn checkout_sparse_and_land(
    app: &CliApp,
    cwd: &std::path::Path,
    server_url: &str,
    token: &str,
) -> TestResult {
    let sparse_co = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            token,
            "checkout",
            "--ref",
            "refs/heads/main",
            "--sparse",
            "src",
            "--workspace-id",
            "ws-agent",
        ])
        .await?;
    assert_eq!(sparse_co.exit_code, CliExitCode::Success);

    let ws_agent_dir = cwd.join(".dvalin/workspaces/ws-agent");
    assert!(!ws_agent_dir.join("dvalin.toml").exists());
    fs::write(ws_agent_dir.join("src/lib.rs"), "pub fn v() -> u32 { 2 }\n")?;

    let commit_sparse = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            token,
            "commit",
            "--no-update-ref",
            "-m",
            "sparse edit",
        ])
        .await?;
    assert_eq!(commit_sparse.exit_code, CliExitCode::Success);
    let commit_env: CliJsonEnvelope<dvalin_cli::CommitOutput> =
        serde_json::from_str(commit_sparse.stdout.trim())?;
    let cs_id = commit_env.data.ok_or("missing commit data")?.changeset.id;

    let land_exec = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            server_url,
            "--token",
            token,
            "land",
            "--changeset",
            &cs_id.to_hex(),
            "--target-ref",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(land_exec.exit_code, CliExitCode::Success);
    Ok(())
}

#[tokio::test]
async fn sync_preserves_full_workspace_after_sparse_secondary_checkout() -> TestResult {
    let (server_url, server_state, _server_dir) = start_mock_server().await?;
    let work_dir = tempfile::tempdir()?;
    let cwd = work_dir.path();
    let app = CliApp::new(Some(cwd.to_path_buf()));
    let token = mint_demo_token(&app, cwd, &server_state).await?;

    let init_exec = app
        .run_args([
            "dvalin",
            "--json",
            "init",
            "--repo",
            "demo",
            "--actor",
            "human:alice",
            "--branch",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(init_exec.exit_code, CliExitCode::Success);

    let ws_create = app
        .run_args([
            "dvalin",
            "--json",
            "workspace",
            "create",
            "ws-init",
            "--activate",
        ])
        .await?;
    assert_eq!(ws_create.exit_code, CliExitCode::Success);

    let ws_init_dir = cwd.join(".dvalin/workspaces/ws-init");
    fs::create_dir_all(ws_init_dir.join("src"))?;
    fs::write(
        ws_init_dir.join("dvalin.toml"),
        "[forge]\ndefault_timeout_secs = 30\n",
    )?;
    fs::write(ws_init_dir.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n")?;

    let commit_init = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            &server_url,
            "--token",
            &token,
            "commit",
            "-m",
            "initial full import",
        ])
        .await?;
    assert_eq!(commit_init.exit_code, CliExitCode::Success);

    checkout_sparse_and_land(&app, cwd, &server_url, &token).await?;

    let sync_full = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            &server_url,
            "--token",
            &token,
            "sync",
            "--workspace-id",
            "ws-init",
        ])
        .await?;
    assert_eq!(sync_full.exit_code, CliExitCode::Success);
    assert!(
        ws_init_dir.join("dvalin.toml").is_file(),
        "full workspace `ws-init` must preserve non-sparse root file `dvalin.toml` across sync"
    );
    assert_eq!(
        fs::read_to_string(ws_init_dir.join("src/lib.rs"))?,
        "pub fn v() -> u32 { 2 }\n"
    );
    Ok(())
}

#[tokio::test]
async fn loopback_client_bypasses_dead_proxy_env_vars() -> TestResult {
    let (server_url, server_state, _server_dir) = start_mock_server().await?;
    let repo = RepoId::parse("dvalin")?;
    let (cs1, _) = seed_initial_repo(&server_state, &repo).await?;

    let tmp = tempfile::tempdir()?;
    let app = CliApp::new(Some(tmp.path().to_path_buf()));
    let key_path = tmp.path().join("proxy.key");
    let _ = dvalin_cli::generate_keypair_file(&key_path)?;
    let signing_key = dvalin_cli::load_signing_key(&key_path)?;
    server_state.set_trusted_issuer(signing_key.verifying_key())?;

    let tok_exec = app
        .run_args([
            "dvalin",
            "--json",
            "auth",
            "token-sign",
            "--key",
            key_path.to_str().ok_or("utf8")?,
            "--repo",
            "dvalin",
            "--subject",
            "agent:proxy-test",
            "--permission",
            "read",
        ])
        .await?;
    let tok_env: CliJsonEnvelope<dvalin_cli::AuthTokenSignOutput> =
        serde_json::from_str(tok_exec.stdout.trim())?;
    let token = tok_env.data.ok_or("missing token")?.token;

    let bin_path = env!("CARGO_BIN_EXE_dvalin");
    let out = tokio::process::Command::new(bin_path)
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("http_proxy", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .env("all_proxy", "http://127.0.0.1:9")
        .env("DVALIN_TOKEN", &token)
        .args([
            "--json",
            "--server",
            &server_url,
            "query",
            "read",
            "--repo",
            "dvalin",
            "--changeset",
            &cs1.to_hex(),
            "--path",
            "README.md",
        ])
        .output()
        .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "loopback client failed under dead proxy env: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let env: CliJsonEnvelope<ReadFileResponse> = serde_json::from_slice(&out.stdout)?;
    assert!(env.ok);
    assert_eq!(
        env.data.ok_or("missing read data")?.data,
        b"# Dvalin\nhello world\n"
    );
    Ok(())
}

#[tokio::test]
async fn config_file_has_0600_mode_and_init_json_redacts_token() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cwd = dir.path();
    let app = CliApp::new(Some(cwd.to_path_buf()));
    let raw_token = "bearer-secret-token-value-must-not-leak";

    let init_json = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            "http://127.0.0.1:8080",
            "--token",
            raw_token,
            "init",
            "--repo",
            "dvalin",
            "--actor",
            "agent:sec",
        ])
        .await?;
    assert_eq!(init_json.exit_code, CliExitCode::Success);
    assert!(
        !init_json.stdout.contains(raw_token),
        "init --json leaked raw bearer token: {}",
        init_json.stdout
    );
    let env: CliJsonEnvelope<InitOutput> = serde_json::from_str(init_json.stdout.trim())?;
    let init_out = env.data.ok_or("missing InitOutput")?;
    assert!(init_out.token_configured);
    assert_eq!(init_out.config.token.as_deref(), Some("[REDACTED]"));

    let init_human = app
        .run_args([
            "dvalin",
            "--server",
            "http://127.0.0.1:8080",
            "--token",
            raw_token,
            "init",
            "--force",
            "--repo",
            "dvalin",
        ])
        .await?;
    assert_eq!(init_human.exit_code, CliExitCode::Success);
    assert!(!init_human.stdout.contains(raw_token));
    assert!(init_human.stdout.contains("[REDACTED]"));

    let cfg_path = config_file_path(cwd);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cfg_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let loaded = WorkspaceConfig::load(&cfg_path)?;
    assert_eq!(loaded.token.as_deref(), Some(raw_token));
    assert!(!format!("{loaded:?}").contains(raw_token));

    // Re-init without token reports token_configured = false while preserving 0o600 permissions.
    let dir_empty = tempfile::tempdir()?;
    let app_empty = CliApp::new(Some(dir_empty.path().to_path_buf()));
    let empty_init = app_empty.run_args(["dvalin", "--json", "init"]).await?;
    assert_eq!(empty_init.exit_code, CliExitCode::Success);
    let empty_env: CliJsonEnvelope<InitOutput> = serde_json::from_str(empty_init.stdout.trim())?;
    let empty_data = empty_env.data.ok_or("missing empty InitOutput")?;
    assert!(!empty_data.token_configured);
    assert_eq!(empty_data.config.token, None);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(config_file_path(dir_empty.path()))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    Ok(())
}

#[tokio::test]
async fn corrupted_frame_and_tampered_changeset_id_are_rejected() -> TestResult {
    let dst_dir = tempfile::tempdir()?;
    let dst_cas = LocalNvmeCas::new(LocalCasConfig::new(dst_dir.path()))?;
    let helper_dir = tempfile::tempdir()?;
    let helper_cas = LocalNvmeCas::new(LocalCasConfig::new(helper_dir.path()))?;

    // 1. Raw blob frame whose payload digest does not match Header ID is rejected BEFORE put_blob.
    let expected_blob = BlobId::hash_bytes(b"authentic-blob");
    let bogus_bytes = b"tampered-raw-payload";
    let bogus_blob = helper_cas.put_blob(bogus_bytes).await?;
    let raw_frames = vec![
        CasStreamFrame::Header {
            id: ObjectId::Blob(expected_blob),
            uncompressed_size: u64::try_from(bogus_bytes.len())?,
            encoding: ObjectEncoding::Raw,
        },
        CasStreamFrame::Chunk {
            id: ObjectId::Blob(expected_blob),
            chunk_index: 0,
            data: bogus_bytes.to_vec(),
        },
        CasStreamFrame::EndOfObject {
            id: ObjectId::Blob(expected_blob),
        },
        CasStreamFrame::Done { object_count: 1 },
    ];
    let frame_err = decode_frames_into_cas(&raw_frames, &[ObjectId::Blob(expected_blob)], &dst_cas)
        .await
        .err()
        .ok_or("expected HashMismatch for corrupted raw frame")?;
    assert!(matches!(
        frame_err,
        CliError::Core(DvalinError::HashMismatch { .. })
    ));
    assert!(!dst_cas.has_blob(&expected_blob).await?);
    assert!(
        !dst_cas.has_blob(&bogus_blob).await?,
        "corrupted raw payload must not be persisted into CAS before verification"
    );

    // 2. Zstd frame with mismatched digest is rejected cleanly without persisting.
    let zstd_tampered = helper_cas
        .get_compressed_object(&ObjectId::Blob(bogus_blob))
        .await?;
    let zstd_frames = vec![
        CasStreamFrame::Header {
            id: ObjectId::Blob(expected_blob),
            uncompressed_size: u64::try_from(bogus_bytes.len())?,
            encoding: ObjectEncoding::Zstd,
        },
        CasStreamFrame::Chunk {
            id: ObjectId::Blob(expected_blob),
            chunk_index: 0,
            data: zstd_tampered,
        },
        CasStreamFrame::EndOfObject {
            id: ObjectId::Blob(expected_blob),
        },
        CasStreamFrame::Done { object_count: 1 },
    ];
    let zstd_err = decode_frames_into_cas(&zstd_frames, &[ObjectId::Blob(expected_blob)], &dst_cas)
        .await
        .err()
        .ok_or("expected HashMismatch for corrupted zstd frame")?;
    assert!(matches!(
        zstd_err,
        CliError::Core(DvalinError::HashMismatch { .. })
    ));
    assert!(!dst_cas.has_blob(&expected_blob).await?);
    assert!(!dst_cas.has_blob(&bogus_blob).await?);

    // 3. Corrupted Changeset ID or fields returned by server are rejected by get_changeset.
    verify_tampered_changeset_rejection().await
}

async fn verify_tampered_changeset_rejection() -> TestResult {
    let repo = RepoId::parse("dvalin")?;
    let tree_id = TreeId::hash_canonical(b"tree");
    let valid_cs = Changeset::from_body(ChangesetBody {
        repo: repo.clone(),
        parents: Vec::new(),
        tree: tree_id,
        author: ActorId::parse("agent:test")?,
        timestamp_ms: 1_700_000_000_000,
        message: "authentic".to_owned(),
        deltas: Vec::new(),
        metadata: BTreeMap::new(),
    })?;
    let other_cs = Changeset::from_body(ChangesetBody {
        repo: repo.clone(),
        parents: Vec::new(),
        tree: tree_id,
        author: ActorId::parse("agent:test")?,
        timestamp_ms: 1_700_000_000_001,
        message: "other".to_owned(),
        deltas: Vec::new(),
        metadata: BTreeMap::new(),
    })?;

    let mut tampered_body_cs = valid_cs.clone();
    "evil-tampered-message".clone_into(&mut tampered_body_cs.message);

    let requested_id = valid_cs.id;
    let swap_id = other_cs.id;
    let mut responses = HashMap::new();
    responses.insert(
        requested_id.to_hex(),
        StoredChangeset {
            seq: WalSeq(1),
            changeset: tampered_body_cs,
        },
    );
    responses.insert(
        swap_id.to_hex(),
        StoredChangeset {
            seq: WalSeq(2),
            changeset: valid_cs,
        },
    );
    let shared_map = Arc::new(responses);

    let app = Router::new().route(
        "/v1/changesets/{repo}/{cs_id}",
        get(move |AxumPath((_r, cs_hex)): AxumPath<(String, String)>| {
            let map = Arc::clone(&shared_map);
            async move {
                match map.get(&cs_hex) {
                    Some(stored) => Json(stored.clone()).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = DvalinClient::new(DvalinClientConfig::new(format!("http://{addr}")))?;
    let body_err = client
        .get_changeset(&repo, &requested_id)
        .await
        .err()
        .ok_or("expected HashMismatch on tampered changeset body")?;
    assert!(matches!(
        body_err,
        CliError::Core(DvalinError::HashMismatch { .. })
    ));

    let swap_err = client
        .get_changeset(&repo, &swap_id)
        .await
        .err()
        .ok_or("expected HashMismatch on substituted changeset")?;
    assert!(matches!(
        swap_err,
        CliError::Core(DvalinError::HashMismatch { .. })
    ));
    Ok(())
}

async fn start_put_batch_recording_server(
    server_cas: LocalNvmeCas,
    call_count: Arc<AtomicUsize>,
    batch_object_counts: Arc<Mutex<Vec<usize>>>,
) -> Result<String, Box<dyn std::error::Error>> {
    let app = Router::new()
        .route(
            "/v1/cas/put-batch",
            post(move |Json(frames): Json<Vec<CasStreamFrame>>| {
                let cas = server_cas.clone();
                let calls = Arc::clone(&call_count);
                let counts = Arc::clone(&batch_object_counts);
                async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    let mut candidate_ids = Vec::new();
                    let mut bytes_received = 0u64;
                    for frame in &frames {
                        match frame {
                            CasStreamFrame::Header { id, .. } => candidate_ids.push(*id),
                            CasStreamFrame::Chunk { data, .. } => {
                                bytes_received = bytes_received
                                    .saturating_add(u64::try_from(data.len()).unwrap_or(0));
                            }
                            CasStreamFrame::EndOfObject { .. } | CasStreamFrame::Done { .. } => {}
                        }
                    }
                    if let Ok(mut guard) = counts.lock() {
                        guard.push(candidate_ids.len());
                    }
                    if let Err(err) = decode_frames_into_cas(&frames, &candidate_ids, &cas).await {
                        return api_error_response(
                            StatusCode::BAD_REQUEST,
                            ApiErrorCode::InvalidRequest,
                            err.to_string(),
                        );
                    }
                    Json(PutBatchResponse {
                        stored: candidate_ids,
                        deduplicated: Vec::new(),
                        bytes_received,
                    })
                    .into_response()
                }
            }),
        )
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(format!("http://{addr}"))
}

#[tokio::test]
async fn put_batch_chunks_multi_object_uploads_by_byte_budget_and_handles_large_object()
-> TestResult {
    let server_dir = tempfile::tempdir()?;
    let server_cas = LocalNvmeCas::new(LocalCasConfig::new(server_dir.path()))?;
    let call_count = Arc::new(AtomicUsize::new(0));
    let batch_object_counts = Arc::new(Mutex::new(Vec::<usize>::new()));
    let server_url = start_put_batch_recording_server(
        server_cas.clone(),
        Arc::clone(&call_count),
        Arc::clone(&batch_object_counts),
    )
    .await?;

    let upload_dir = tempfile::tempdir()?;
    let client_cas = LocalNvmeCas::new(LocalCasConfig::new(upload_dir.path()))?;
    let client = DvalinClient::new(DvalinClientConfig::new(server_url))?;

    // 1. Three 6 MiB blobs (18 MiB total > 16 MiB MAX_PUT_BATCH_BYTES) must split across 2 requests.
    let mut ids = Vec::new();
    let mut sizes = BTreeMap::new();
    for byte_val in [0u8, 1u8, 2u8] {
        let data = vec![byte_val; 6 * 1024 * 1024];
        let id = client_cas.put_blob(&data).await?;
        let obj = ObjectId::Blob(id);
        ids.push(obj);
        sizes.insert(obj, u64::try_from(data.len())?);
    }

    let frames = encode_objects_as_frames(&client_cas, &ids, &sizes, ObjectEncoding::Raw).await?;
    let resp = client.put_batch(&frames).await?;
    assert_eq!(resp.stored.len(), 3);
    assert_eq!(call_count.load(Ordering::Relaxed), 2);
    {
        let guard = batch_object_counts.lock().map_err(|_| "poisoned lock")?;
        assert_eq!(*guard, vec![2, 1]);
    }
    for obj in &ids {
        assert!(server_cas.has_object(obj).await?);
    }

    // 2. A single 17 MiB object (> MAX_PUT_BATCH_BYTES = 16 MiB) still uploads in its own batch.
    call_count.store(0, Ordering::Relaxed);
    let large_data = vec![3u8; MAX_PUT_BATCH_BYTES + 1024 * 1024];
    let large_id = client_cas.put_blob(&large_data).await?;
    let large_obj = ObjectId::Blob(large_id);
    let large_sizes = BTreeMap::from([(large_obj, u64::try_from(large_data.len())?)]);
    let large_frames =
        encode_objects_as_frames(&client_cas, &[large_obj], &large_sizes, ObjectEncoding::Raw)
            .await?;
    let large_resp = client.put_batch(&large_frames).await?;
    assert_eq!(large_resp.stored, vec![large_obj]);
    assert_eq!(call_count.load(Ordering::Relaxed), 1);
    assert_eq!(server_cas.get_blob(&large_id).await?, large_data);

    // 3. Many tiny objects exceeding MAX_PUT_BATCH_FRAMES chunk cleanly across multiple requests.
    call_count.store(0, Ordering::Relaxed);
    let tiny_count = (MAX_PUT_BATCH_FRAMES / 3) + 25;
    let mut tiny_ids = Vec::with_capacity(tiny_count);
    let mut tiny_sizes = BTreeMap::new();
    for idx in 0..tiny_count {
        let data = format!("tiny-blob-{idx}").into_bytes();
        let id = client_cas.put_blob(&data).await?;
        let obj = ObjectId::Blob(id);
        tiny_ids.push(obj);
        tiny_sizes.insert(obj, u64::try_from(data.len())?);
    }
    let tiny_frames =
        encode_objects_as_frames(&client_cas, &tiny_ids, &tiny_sizes, ObjectEncoding::Raw).await?;
    let tiny_resp = client.put_batch(&tiny_frames).await?;
    assert_eq!(tiny_resp.stored.len(), tiny_count);
    assert!(call_count.load(Ordering::Relaxed) >= 2);
    Ok(())
}

struct SparseSyncFixture {
    root_tree: TreeId,
    b_readme: BlobId,
    b_lib: BlobId,
    b_script: BlobId,
    b_other: BlobId,
    b_guide: BlobId,
    docs_tree_id: TreeId,
    other_tree_id: TreeId,
}

async fn seed_sparse_sync_fixture(
    server_cas: &LocalNvmeCas,
) -> Result<SparseSyncFixture, Box<dyn std::error::Error>> {
    let b_readme = server_cas.put_blob(b"root readme").await?;
    let b_lib = server_cas.put_blob(b"pub fn app() {}").await?;
    let b_script = server_cas.put_blob(b"#!/bin/sh\necho app\n").await?;
    let b_other = server_cas.put_blob(b"unrelated crate payload").await?;
    let b_guide = server_cas.put_blob(b"unrelated docs guide").await?;

    let snap = build_merkle_tree([
        LeafEntry::new(
            CanonicalPath::parse("README.md")?,
            FileMode::Regular,
            LeafKind::Blob {
                id: b_readme,
                size: 11,
            },
        )?,
        LeafEntry::new(
            CanonicalPath::parse("crates/app/src/lib.rs")?,
            FileMode::Regular,
            LeafKind::Blob {
                id: b_lib,
                size: 15,
            },
        )?,
        LeafEntry::new(
            CanonicalPath::parse("crates/app/run.sh")?,
            FileMode::Executable,
            LeafKind::Blob {
                id: b_script,
                size: 19,
            },
        )?,
        LeafEntry::new(
            CanonicalPath::parse("crates/other/secret.txt")?,
            FileMode::Regular,
            LeafKind::Blob {
                id: b_other,
                size: 23,
            },
        )?,
        LeafEntry::new(
            CanonicalPath::parse("docs/guide.md")?,
            FileMode::Regular,
            LeafKind::Blob {
                id: b_guide,
                size: 20,
            },
        )?,
    ])?;
    for tree in snap.trees.values() {
        let _ = server_cas.put_tree(tree).await?;
    }
    let root_obj = server_cas.get_tree(&snap.root).await?;
    let EntryKind::Tree { id: docs_tree_id } =
        root_obj.get("docs").ok_or("missing docs tree")?.kind
    else {
        return Err("docs is not a tree".into());
    };
    let EntryKind::Tree { id: crates_tree_id } =
        root_obj.get("crates").ok_or("missing crates tree")?.kind
    else {
        return Err("crates is not a tree".into());
    };
    let crates_tree = server_cas.get_tree(&crates_tree_id).await?;
    let EntryKind::Tree { id: other_tree_id } = crates_tree
        .get("other")
        .ok_or("missing crates/other tree")?
        .kind
    else {
        return Err("crates/other is not a tree".into());
    };

    Ok(SparseSyncFixture {
        root_tree: snap.root,
        b_readme,
        b_lib,
        b_script,
        b_other,
        b_guide,
        docs_tree_id,
        other_tree_id,
    })
}

async fn start_sparse_recording_server(
    server_cas: LocalNvmeCas,
    requested_ids: Arc<Mutex<Vec<ObjectId>>>,
) -> Result<String, Box<dyn std::error::Error>> {
    let srv_cas_has = server_cas.clone();
    let app = Router::new()
        .route(
            "/v1/cas/has-many",
            post(move |Json(req): Json<HasManyRequest>| {
                let cas = srv_cas_has.clone();
                async move {
                    let flags = cas.has_many(&req.ids).await.unwrap_or_default();
                    let mut present = Vec::new();
                    let mut missing = Vec::new();
                    for (id, ok) in req.ids.into_iter().zip(flags) {
                        if ok {
                            present.push(id);
                        } else {
                            missing.push(id);
                        }
                    }
                    Json(HasManyResponse { present, missing })
                }
            }),
        )
        .route(
            "/v1/cas/get-batch",
            post(move |Json(req): Json<GetBatchRequest>| {
                let cas = server_cas.clone();
                let log = Arc::clone(&requested_ids);
                async move {
                    if let Ok(mut guard) = log.lock() {
                        guard.extend_from_slice(&req.ids);
                    }
                    let mut sizes = BTreeMap::new();
                    for &id in &req.ids {
                        let len = match id {
                            ObjectId::Blob(b) => {
                                u64::try_from(cas.get_blob(&b).await.map_or(0, |v| v.len()))
                                    .unwrap_or(0)
                            }
                            ObjectId::Tree(t) => u64::try_from(
                                cas.get_tree(&t)
                                    .await
                                    .ok()
                                    .and_then(|tr| tr.canonical_bytes().ok())
                                    .map_or(0, |v| v.len()),
                            )
                            .unwrap_or(0),
                        };
                        sizes.insert(id, len);
                    }
                    let frames =
                        encode_objects_as_frames(&cas, &req.ids, &sizes, req.preferred_encoding)
                            .await
                            .unwrap_or_default();
                    Json(frames)
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(format!("http://{addr}"))
}

#[tokio::test]
async fn sync_tree_from_server_with_sparse_prefixes_skips_unrelated_blobs_and_subtrees()
-> TestResult {
    let server_dir = tempfile::tempdir()?;
    let server_cas = LocalNvmeCas::new(LocalCasConfig::new(server_dir.path()))?;
    let requested_ids = Arc::new(Mutex::new(Vec::<ObjectId>::new()));
    let fx = seed_sparse_sync_fixture(&server_cas).await?;
    let server_url = start_sparse_recording_server(server_cas, Arc::clone(&requested_ids)).await?;

    let client = DvalinClient::new(DvalinClientConfig::new(server_url))?;
    let local_dir = tempfile::tempdir()?;
    let local_cas = LocalNvmeCas::new(LocalCasConfig::new(local_dir.path()))?;
    let repo = RepoId::parse("dvalin")?;
    let sparse_prefixes = vec![CanonicalPath::parse("crates/app")?];
    let mut events = Vec::new();

    let downloaded = sync_tree_from_server(
        &client,
        &local_cas,
        &repo,
        fx.root_tree,
        &sparse_prefixes,
        &mut events,
    )
    .await?;
    assert!(downloaded >= 2);

    // Sparse blobs ARE downloaded.
    assert!(local_cas.has_blob(&fx.b_lib).await?);
    assert!(local_cas.has_blob(&fx.b_script).await?);

    // Unrelated blobs and unrelated subdirectories are NOT downloaded or requested.
    assert!(!local_cas.has_blob(&fx.b_readme).await?);
    assert!(!local_cas.has_blob(&fx.b_other).await?);
    assert!(!local_cas.has_blob(&fx.b_guide).await?);
    assert!(
        !local_cas
            .has_object(&ObjectId::Tree(fx.docs_tree_id))
            .await?
    );
    assert!(
        !local_cas
            .has_object(&ObjectId::Tree(fx.other_tree_id))
            .await?
    );

    let fetched = requested_ids.lock().map_err(|_| "poisoned lock")?.clone();
    for forbidden in [
        ObjectId::Blob(fx.b_readme),
        ObjectId::Blob(fx.b_other),
        ObjectId::Blob(fx.b_guide),
        ObjectId::Tree(fx.docs_tree_id),
        ObjectId::Tree(fx.other_tree_id),
    ] {
        assert!(
            !fetched.contains(&forbidden),
            "sparse sync unexpectedly requested {forbidden}"
        );
    }
    Ok(())
}

async fn seed_malicious_symlink_commit(
    server_state: &MockServerState,
    repo: &RepoId,
    parent: ChangesetId,
) -> Result<(), Box<dyn std::error::Error>> {
    let evil_target = server_state.cas.put_blob(b"../../../etc/passwd").await?;
    let mut bad_tree = Tree::new();
    bad_tree.insert(TreeEntry::new(
        "escape",
        EntryKind::Symlink {
            target: evil_target,
        },
        FileMode::Symlink,
    )?)?;
    let bad_tree_id = server_state.cas.put_tree(&bad_tree).await?;
    let bad_cs = Changeset::from_body(ChangesetBody {
        repo: repo.clone(),
        parents: vec![parent],
        tree: bad_tree_id,
        author: ActorId::parse("user:bad")?,
        timestamp_ms: 1_700_000_009_999,
        message: "malicious symlink tree".to_owned(),
        deltas: vec![PathDelta {
            path: CanonicalPath::parse("escape")?,
            kind: DeltaKind::Added,
        }],
        metadata: BTreeMap::new(),
    })?;
    let bad_cs_id = bad_cs.id;
    {
        let mut guard = server_state.inner.lock().map_err(|_| "poisoned lock")?;
        let seq = WalSeq(guard.next_seq);
        guard.next_seq += 1;
        guard.changesets.insert(
            bad_cs_id,
            StoredChangeset {
                seq,
                changeset: bad_cs,
            },
        );
    }
    server_state.set_ref(
        repo.clone(),
        RefName::parse("refs/heads/main")?,
        bad_cs_id,
        2,
    )?;
    Ok(())
}

#[tokio::test]
async fn atomic_workspace_refresh_preserves_existing_workspace_on_materialize_failure() -> TestResult
{
    let (server_url, server_state, _server_dir) = start_mock_server().await?;
    let repo = RepoId::parse("dvalin")?;
    let (cs1, _) = seed_initial_repo(&server_state, &repo).await?;

    let client_dir = tempfile::tempdir()?;
    let cwd = client_dir.path();
    let app = CliApp::new(Some(cwd.to_path_buf()));
    let token = mint_demo_token(&app, cwd, &server_state).await?;

    let init_exec = app
        .run_args([
            "dvalin",
            "--json",
            "--server",
            &server_url,
            "--token",
            &token,
            "init",
            "--repo",
            "dvalin",
            "--actor",
            "human:alice",
            "--branch",
            "refs/heads/main",
        ])
        .await?;
    assert_eq!(init_exec.exit_code, CliExitCode::Success);

    let co_exec = app
        .run_args([
            "dvalin",
            "--json",
            "checkout",
            "--workspace-id",
            "ws-atomic",
        ])
        .await?;
    assert_eq!(co_exec.exit_code, CliExitCode::Success);
    let ws_path = cwd.join(".dvalin/workspaces/ws-atomic");
    assert_eq!(
        fs::read_to_string(ws_path.join("README.md"))?,
        "# Dvalin\nhello world\n"
    );

    seed_malicious_symlink_commit(&server_state, &repo, cs1).await?;

    let sync_fail = app.run_args(["dvalin", "--json", "sync"]).await?;
    assert_ne!(
        sync_fail.exit_code,
        CliExitCode::Success,
        "sync against symlink-escape tree must fail"
    );

    // Previous workspace files, config, and status MUST remain completely intact!
    assert_eq!(
        fs::read_to_string(ws_path.join("README.md"))?,
        "# Dvalin\nhello world\n"
    );
    assert_eq!(
        fs::read_to_string(ws_path.join("crates/app/src/lib.rs"))?,
        "line1\nline2\nline3\n"
    );
    let cfg = WorkspaceConfig::load(&config_file_path(cwd))?;
    assert_eq!(cfg.base_changeset, Some(cs1));

    let status_after = app.run_args(["dvalin", "--json", "status"]).await?;
    assert_eq!(status_after.exit_code, CliExitCode::Success);
    let status_env: CliJsonEnvelope<dvalin_core::WorkspaceStatus> =
        serde_json::from_str(status_after.stdout.trim())?;
    let status_data = status_env.data.ok_or("missing status")?;
    assert_eq!(status_data.base_changeset, cs1);
    assert_eq!(status_data.dirty.len(), 0);

    // No leftover staging or backup directories in .dvalin/workspaces.
    for entry in fs::read_dir(cwd.join(".dvalin/workspaces"))? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".dvalin-stage-") && !name.starts_with(".dvalin-bak-"),
            "unexpected leftover temp dir `{name}`"
        );
    }
    Ok(())
}
