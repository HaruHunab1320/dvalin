//! `HTTP/2` + `rustls` transport router, listener loop, and `CAS` batch endpoints.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use dvalin_cas::DEFAULT_CHUNK_SIZE;
use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CasStore, DvalinError, MetadataStore, ObjectId, Permission,
    RepoId, Tree, TreeId,
};
use dvalin_proto::PROTOCOL_VERSION;
use dvalin_proto::v1::{
    CasStreamFrame, CommitRequest, CommitResponse, GetBatchRequest, HasManyRequest,
    HasManyResponse, LandRequest, LandResponse, MergeRequest, MergeResponse, ObjectEncoding,
    PutBatchResponse, RebaseRequest, SignedCapabilityToken,
};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;

use crate::audit::{record_audit_best_effort, record_audit_event};
use crate::auth::{AuthVerifier, extract_bearer_from_header};
use crate::error::{ApiJson, ServerError};
use crate::ops::ServerMetrics;

const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Shared server dependency state injected into all `axum` handlers.
#[derive(Clone)]
pub struct ServerState {
    /// Content-addressed blob and tree store.
    pub cas: Arc<dyn CasStore>,
    /// Authoritative `SQLite` WAL metadata, ref, and audit store.
    pub store: Arc<dyn MetadataStore>,
    /// `Ed25519` capability token verifier.
    pub auth: Arc<AuthVerifier>,
    /// Lock-free operational counters and gauges exposed on `GET /metrics`.
    pub metrics: Arc<ServerMetrics>,
}

impl fmt::Debug for ServerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerState")
            .field("auth", &self.auth)
            .field("metrics", &self.metrics)
            .finish_non_exhaustive()
    }
}

impl ServerState {
    /// Creates a new [`ServerState`] from `cas`, `store`, and `auth`.
    #[must_use]
    pub fn new(
        cas: Arc<dyn CasStore>,
        store: Arc<dyn MetadataStore>,
        auth: Arc<AuthVerifier>,
    ) -> Self {
        Self {
            cas,
            store,
            auth,
            metrics: Arc::new(ServerMetrics::new()),
        }
    }

    /// Overrides the shared [`ServerMetrics`] registry attached to this [`ServerState`].
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<ServerMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    pub(crate) async fn authorize(
        &self,
        token: &SignedCapabilityToken,
        repo: &RepoId,
        permission: Permission,
        path: Option<&CanonicalPath>,
        route: &str,
    ) -> Result<(), ServerError> {
        if let Err(err) = self.auth.authorize(token, repo, permission, path) {
            if matches!(err, ServerError::PermissionDenied(_)) {
                record_audit_best_effort(
                    &*self.store,
                    Some(repo),
                    &token.payload.subject,
                    "auth.denied",
                    json!({
                        "route": route,
                        "token_id": token.payload.token_id,
                        "token_repo": token.payload.scope.repo,
                        "target_repo": repo,
                        "permission": permission,
                        "path": path.map(CanonicalPath::as_str),
                        "reason": err.to_string(),
                    }),
                )
                .await;
            }
            return Err(err);
        }
        Ok(())
    }
}

pub(crate) fn anonymous_actor() -> ActorId {
    match ActorId::parse("anonymous") {
        Ok(actor) => actor,
        Err(_) => unreachable!("literal `anonymous` is always a valid ActorId"),
    }
}

async fn audit_and_unauth(state: &ServerState, route: &str, reason: String) -> ServerError {
    record_audit_best_effort(
        &*state.store,
        None,
        &anonymous_actor(),
        "auth.unauthenticated",
        json!({ "route": route, "reason": reason }),
    )
    .await;
    ServerError::Unauthenticated(reason)
}

/// Request-parts extractor that validates the `Authorization: Bearer` `Ed25519` capability token
/// before parsing request bodies, logging unauthenticated rejections (`401`) to the audit log.
pub(crate) struct VerifiedToken(pub(crate) SignedCapabilityToken);

impl FromRequestParts<ServerState> for VerifiedToken {
    type Rejection = ServerError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ServerState,
    ) -> Result<Self, Self::Rejection> {
        let route = parts.uri.path().to_owned();
        let Some(auth_header) = parts.headers.get(AUTHORIZATION) else {
            return Err(
                audit_and_unauth(state, &route, "missing Authorization header".to_owned()).await,
            );
        };

        let Ok(header_str) = auth_header.to_str() else {
            return Err(audit_and_unauth(
                state,
                &route,
                "Authorization header is not valid ASCII/UTF-8".to_owned(),
            )
            .await);
        };

        let token = match extract_bearer_from_header(header_str) {
            Ok(tok) => tok,
            Err(err) => {
                record_audit_best_effort(
                    &*state.store,
                    None,
                    &anonymous_actor(),
                    "auth.unauthenticated",
                    json!({ "route": route, "reason": err.to_string() }),
                )
                .await;
                return Err(err);
            }
        };

        if let Err(err) = state.auth.verify_token(&token) {
            record_audit_best_effort(
                &*state.store,
                None,
                &anonymous_actor(),
                "auth.unauthenticated",
                json!({
                    "route": route,
                    "claimed_subject": token.payload.subject,
                    "token_id": token.payload.token_id,
                    "reason": err.to_string(),
                }),
            )
            .await;
            return Err(err);
        }

        Ok(Self(token))
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: u32,
}

async fn health_handler() -> (StatusCode, Json<HealthResponse>) {
    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok",
            version: PROTOCOL_VERSION,
        }),
    )
}

async fn metrics_handler(State(state): State<ServerState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        state.metrics.render_prometheus(),
    )
}

async fn track_http_metrics(
    State(state): State<ServerState>,
    req: Request,
    next: Next,
) -> Response {
    state.metrics.inc_http_requests();
    next.run(req).await
}

#[derive(Deserialize, Default)]
pub(crate) struct PutBatchQuery {
    repo: Option<String>,
}

fn resolve_put_batch_repo(
    query: &PutBatchQuery,
    headers: &HeaderMap,
    token: &SignedCapabilityToken,
) -> Result<RepoId, ServerError> {
    if let Some(raw_repo) = &query.repo {
        return RepoId::parse(raw_repo).map_err(ServerError::from);
    }
    if let Some(header_val) = headers.get("x-dvalin-repo") {
        let raw = header_val
            .to_str()
            .map_err(|_| ServerError::InvalidRequest("invalid x-dvalin-repo header".to_owned()))?;
        return RepoId::parse(raw.trim()).map_err(ServerError::from);
    }
    Ok(token.payload.scope.repo.clone())
}

pub(crate) async fn cas_has_many_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<HasManyRequest>,
) -> Result<Json<HasManyResponse>, ServerError> {
    state
        .authorize(
            &token,
            &req.repo,
            Permission::Read,
            None,
            "/v1/cas/has-many",
        )
        .await?;

    let flags = state.cas.has_many(&req.ids).await?;
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for (id, exists) in req.ids.iter().zip(flags) {
        if exists {
            present.push(*id);
        } else {
            missing.push(*id);
        }
    }

    state
        .metrics
        .add_cas_hits(u64::try_from(present.len()).unwrap_or(u64::MAX));
    state
        .metrics
        .add_cas_misses(u64::try_from(missing.len()).unwrap_or(u64::MAX));

    record_audit_event(
        &*state.store,
        Some(&req.repo),
        &token.payload.subject,
        "cas.has_many",
        json!({
            "requested": req.ids.len(),
            "present": present.len(),
            "missing": missing.len(),
        }),
    )
    .await?;

    Ok(Json(HasManyResponse { present, missing }))
}

struct PendingCasObject {
    id: ObjectId,
    uncompressed_size: u64,
    next_chunk_index: u32,
    data: Vec<u8>,
}

async fn persist_verified_object(
    cas: &dyn CasStore,
    id: ObjectId,
    bytes: &[u8],
) -> Result<bool, ServerError> {
    match id {
        ObjectId::Blob(expected_blob) => {
            let actual = BlobId::hash_bytes(bytes);
            if actual != expected_blob {
                return Err(ServerError::HashMismatch {
                    expected: expected_blob.to_hex(),
                    actual: actual.to_hex(),
                });
            }
            if cas.has_blob(&expected_blob).await? {
                return Ok(false);
            }
            let stored = cas.put_blob(bytes).await?;
            if stored != expected_blob {
                return Err(ServerError::HashMismatch {
                    expected: expected_blob.to_hex(),
                    actual: stored.to_hex(),
                });
            }
            Ok(true)
        }
        ObjectId::Tree(expected_tree) => {
            let actual = TreeId::hash_canonical(bytes);
            if actual != expected_tree {
                return Err(ServerError::HashMismatch {
                    expected: expected_tree.to_hex(),
                    actual: actual.to_hex(),
                });
            }
            let tree = Tree::from_canonical_bytes(bytes)?;
            let recomputed = tree.compute_id()?;
            if recomputed != expected_tree {
                return Err(ServerError::HashMismatch {
                    expected: expected_tree.to_hex(),
                    actual: recomputed.to_hex(),
                });
            }
            if cas.has_object(&id).await? {
                return Ok(false);
            }
            let stored = cas.put_tree(&tree).await?;
            if stored != expected_tree {
                return Err(ServerError::HashMismatch {
                    expected: expected_tree.to_hex(),
                    actual: stored.to_hex(),
                });
            }
            Ok(true)
        }
    }
}

fn append_cas_chunk(
    current: Option<&mut PendingCasObject>,
    id: ObjectId,
    chunk_index: u32,
    data: &[u8],
    bytes_received: &mut u64,
) -> Result<(), ServerError> {
    let Some(pending) = current else {
        return Err(ServerError::InvalidRequest(
            "received CAS `Chunk` without an active object header".to_owned(),
        ));
    };
    if id != pending.id {
        return Err(ServerError::InvalidRequest(format!(
            "CAS chunk object mismatch: expected {}, got {id}",
            pending.id
        )));
    }
    if chunk_index != pending.next_chunk_index {
        return Err(ServerError::InvalidRequest(format!(
            "out-of-order CAS chunk: expected index {}, got {chunk_index}",
            pending.next_chunk_index
        )));
    }
    pending.next_chunk_index = pending
        .next_chunk_index
        .checked_add(1)
        .ok_or_else(|| ServerError::InvalidRequest("chunk index overflow".to_owned()))?;
    let chunk_len = u64::try_from(data.len())
        .map_err(|_| ServerError::InvalidRequest("chunk length overflow".to_owned()))?;
    *bytes_received = bytes_received
        .checked_add(chunk_len)
        .ok_or_else(|| ServerError::InvalidRequest("byte counter overflow".to_owned()))?;
    pending.data.extend_from_slice(data);
    Ok(())
}

async fn finish_pending_cas_object(
    cas: &dyn CasStore,
    pending_opt: Option<PendingCasObject>,
    expected_id: ObjectId,
) -> Result<bool, ServerError> {
    let Some(pending) = pending_opt else {
        return Err(ServerError::InvalidRequest(
            "received CAS `EndOfObject` without an active object".to_owned(),
        ));
    };
    if expected_id != pending.id {
        return Err(ServerError::InvalidRequest(format!(
            "CAS EndOfObject mismatch: expected {}, got {expected_id}",
            pending.id
        )));
    }
    let actual_size = u64::try_from(pending.data.len())
        .map_err(|_| ServerError::InvalidRequest("object size exceeds u64::MAX".to_owned()))?;
    if actual_size != pending.uncompressed_size {
        return Err(ServerError::InvalidRequest(format!(
            "CAS object size mismatch for {}: declared {}, received {actual_size}",
            pending.id, pending.uncompressed_size
        )));
    }
    persist_verified_object(cas, pending.id, &pending.data).await
}

async fn ingest_cas_frames(
    cas: &dyn CasStore,
    frames: Vec<CasStreamFrame>,
) -> Result<PutBatchResponse, ServerError> {
    let mut current: Option<PendingCasObject> = None;
    let mut completed_count = 0_u64;
    let mut saw_done = false;
    let mut bytes_received = 0_u64;
    let mut stored = Vec::new();
    let mut deduplicated = Vec::new();

    for frame in frames {
        if saw_done {
            return Err(ServerError::InvalidRequest(
                "received CAS stream frame after `Done`".to_owned(),
            ));
        }
        match frame {
            CasStreamFrame::Header {
                id,
                uncompressed_size,
                encoding,
            } => {
                if current.is_some() {
                    return Err(ServerError::InvalidRequest(
                        "received CAS `Header` before closing previous object".to_owned(),
                    ));
                }
                if encoding != ObjectEncoding::Raw {
                    return Err(ServerError::InvalidRequest(
                        "only `raw` CAS transfer encoding is supported on put-batch".to_owned(),
                    ));
                }
                let cap = usize::try_from(uncompressed_size)
                    .unwrap_or(0)
                    .min(1024 * 1024);
                current = Some(PendingCasObject {
                    id,
                    uncompressed_size,
                    next_chunk_index: 0,
                    data: Vec::with_capacity(cap),
                });
            }
            CasStreamFrame::Chunk {
                id,
                chunk_index,
                data,
            } => append_cas_chunk(
                current.as_mut(),
                id,
                chunk_index,
                &data,
                &mut bytes_received,
            )?,
            CasStreamFrame::EndOfObject { id } => {
                if finish_pending_cas_object(cas, current.take(), id).await? {
                    stored.push(id);
                } else {
                    deduplicated.push(id);
                }
                completed_count = completed_count.saturating_add(1);
            }
            CasStreamFrame::Done { object_count } => {
                if current.is_some() {
                    return Err(ServerError::InvalidRequest(
                        "received CAS `Done` before `EndOfObject`".to_owned(),
                    ));
                }
                if object_count != completed_count {
                    return Err(ServerError::InvalidRequest(format!(
                        "CAS `Done` object_count {object_count} does not match {completed_count} objects"
                    )));
                }
                saw_done = true;
            }
        }
    }

    if current.is_some() {
        return Err(ServerError::InvalidRequest(
            "unterminated CAS object stream: missing `EndOfObject`".to_owned(),
        ));
    }

    Ok(PutBatchResponse {
        stored,
        deduplicated,
        bytes_received,
    })
}

pub(crate) async fn cas_put_batch_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    Query(query): Query<PutBatchQuery>,
    headers: HeaderMap,
    ApiJson(frames): ApiJson<Vec<CasStreamFrame>>,
) -> Result<Json<PutBatchResponse>, ServerError> {
    let repo = resolve_put_batch_repo(&query, &headers, &token)?;
    state
        .authorize(&token, &repo, Permission::Write, None, "/v1/cas/put-batch")
        .await?;

    let response = ingest_cas_frames(&*state.cas, frames).await?;

    record_audit_event(
        &*state.store,
        Some(&repo),
        &token.payload.subject,
        "cas.put_batch",
        json!({
            "stored": response.stored.len(),
            "deduplicated": response.deduplicated.len(),
            "bytes_received": response.bytes_received,
        }),
    )
    .await?;

    Ok(Json(response))
}

pub(crate) async fn cas_get_batch_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<GetBatchRequest>,
) -> Result<Json<Vec<CasStreamFrame>>, ServerError> {
    state
        .authorize(
            &token,
            &req.repo,
            Permission::Read,
            None,
            "/v1/cas/get-batch",
        )
        .await?;

    let mut frames = Vec::new();
    let mut seen = BTreeSet::new();
    let mut emitted_count = 0_u64;

    for id in &req.ids {
        if !seen.insert(*id) {
            continue;
        }
        let payload = match id {
            ObjectId::Blob(blob_id) => match state.cas.get_blob(blob_id).await {
                Ok(bytes) => {
                    state.metrics.add_cas_hits(1);
                    bytes
                }
                Err(err) => {
                    if matches!(err, DvalinError::NotFound { .. }) {
                        state.metrics.add_cas_misses(1);
                    }
                    return Err(ServerError::from(err));
                }
            },
            ObjectId::Tree(tree_id) => match state.cas.get_tree(tree_id).await {
                Ok(tree) => {
                    state.metrics.add_cas_hits(1);
                    tree.canonical_bytes()?
                }
                Err(err) => {
                    if matches!(err, DvalinError::NotFound { .. }) {
                        state.metrics.add_cas_misses(1);
                    }
                    return Err(ServerError::from(err));
                }
            },
        };
        let uncompressed_size = u64::try_from(payload.len())
            .map_err(|_| ServerError::Internal("object size exceeds u64::MAX".to_owned()))?;
        frames.push(CasStreamFrame::Header {
            id: *id,
            uncompressed_size,
            encoding: ObjectEncoding::Raw,
        });

        for (idx, chunk) in payload.chunks(DEFAULT_CHUNK_SIZE).enumerate() {
            let chunk_index = u32::try_from(idx)
                .map_err(|_| ServerError::Internal("chunk index overflow".to_owned()))?;
            frames.push(CasStreamFrame::Chunk {
                id: *id,
                chunk_index,
                data: chunk.to_vec(),
            });
        }

        frames.push(CasStreamFrame::EndOfObject { id: *id });
        emitted_count = emitted_count.saturating_add(1);
    }

    frames.push(CasStreamFrame::Done {
        object_count: emitted_count,
    });

    record_audit_event(
        &*state.store,
        Some(&req.repo),
        &token.payload.subject,
        "cas.get_batch",
        json!({
            "requested": req.ids.len(),
            "emitted": emitted_count,
        }),
    )
    .await?;

    Ok(Json(frames))
}

async fn vcs_commit_metrics_handler(
    State(state): State<ServerState>,
    token: VerifiedToken,
    req: ApiJson<CommitRequest>,
) -> Result<Json<CommitResponse>, ServerError> {
    match crate::api::vcs_commit_handler(State(state.clone()), token, req).await {
        Ok(resp) => {
            state.metrics.inc_vcs_commits();
            Ok(resp)
        }
        Err(err) => {
            if matches!(err, ServerError::Conflict { .. }) {
                state.metrics.inc_vcs_conflicts();
            }
            Err(err)
        }
    }
}

async fn vcs_merge_metrics_handler(
    State(state): State<ServerState>,
    token: VerifiedToken,
    req: ApiJson<MergeRequest>,
) -> Result<Json<MergeResponse>, ServerError> {
    match crate::api::vcs_merge_handler(State(state.clone()), token, req).await {
        Ok(Json(resp)) => {
            if matches!(resp, MergeResponse::Conflicts { .. }) {
                state.metrics.inc_vcs_conflicts();
            }
            Ok(Json(resp))
        }
        Err(err) => {
            if matches!(err, ServerError::Conflict { .. }) {
                state.metrics.inc_vcs_conflicts();
            }
            Err(err)
        }
    }
}

async fn vcs_rebase_metrics_handler(
    State(state): State<ServerState>,
    token: VerifiedToken,
    req: ApiJson<RebaseRequest>,
) -> Result<Json<MergeResponse>, ServerError> {
    match crate::api::vcs_rebase_handler(State(state.clone()), token, req).await {
        Ok(Json(resp)) => {
            if matches!(resp, MergeResponse::Conflicts { .. }) {
                state.metrics.inc_vcs_conflicts();
            }
            Ok(Json(resp))
        }
        Err(err) => {
            if matches!(err, ServerError::Conflict { .. }) {
                state.metrics.inc_vcs_conflicts();
            }
            Err(err)
        }
    }
}

async fn vcs_land_metrics_handler(
    State(state): State<ServerState>,
    token: VerifiedToken,
    req: ApiJson<LandRequest>,
) -> Result<Json<LandResponse>, ServerError> {
    match crate::api::vcs_land_handler(State(state.clone()), token, req).await {
        Ok(Json(resp)) => {
            match &resp {
                LandResponse::Landed { .. } => state.metrics.inc_vcs_lands(),
                LandResponse::Conflicts { .. } => state.metrics.inc_vcs_conflicts(),
            }
            Ok(Json(resp))
        }
        Err(err) => {
            if matches!(err, ServerError::Conflict { .. }) {
                state.metrics.inc_vcs_conflicts();
            }
            Err(err)
        }
    }
}

/// Builds the `axum::Router` for all `v1` control-plane endpoints.
pub fn build_router(state: ServerState) -> Router {
    Router::new()
        .route("/v1/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .route("/v1/cas/has-many", post(cas_has_many_handler))
        .route("/v1/cas/put-batch", post(cas_put_batch_handler))
        .route("/v1/cas/get-batch", post(cas_get_batch_handler))
        .route("/v1/refs/{repo}", get(crate::api::list_refs_handler))
        .route(
            "/v1/changesets/{repo}/{changeset_id}",
            get(crate::api::get_changeset_handler),
        )
        .route("/v1/vcs/commit", post(vcs_commit_metrics_handler))
        .route("/v1/vcs/merge", post(vcs_merge_metrics_handler))
        .route("/v1/vcs/rebase", post(vcs_rebase_metrics_handler))
        .route("/v1/vcs/land", post(vcs_land_metrics_handler))
        .route("/v1/query/read", post(crate::api::query_read_handler))
        .route("/v1/query/tree", post(crate::api::query_tree_handler))
        .route("/v1/query/diff", post(crate::api::query_diff_handler))
        .route("/v1/query/history", post(crate::api::query_history_handler))
        .route("/v1/query/blame", post(crate::api::query_blame_handler))
        .route(
            "/v1/query/affected",
            post(crate::api::query_affected_handler),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            track_http_metrics,
        ))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(state)
}

async fn drive_connection<I>(
    io: I,
    router: Router,
    peer_addr: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    let hyper_service = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
        let svc = router.clone();
        async move { svc.oneshot(req.map(axum::body::Body::new)).await }
    });

    let builder = AutoConnBuilder::new(TokioExecutor::new());
    let mut conn = pin!(builder.serve_connection(io, hyper_service));
    let mut shutting_down = *shutdown_rx.borrow();
    if shutting_down {
        conn.as_mut().graceful_shutdown();
    }

    loop {
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(err) = res {
                    tracing::debug!(%peer_addr, "connection closed with error: {err}");
                }
                break;
            }
            changed = shutdown_rx.changed(), if !shutting_down => {
                if changed.is_ok() && *shutdown_rx.borrow() {
                    shutting_down = true;
                    conn.as_mut().graceful_shutdown();
                } else {
                    break;
                }
            }
        }
    }
}

/// Serves `state` on `listener` over `HTTP/2` + `HTTP/1.1` (with optional `rustls` TLS) until
/// `shutdown` resolves, then gracefully drains active connections.
///
/// # Errors
///
/// Returns [`ServerError::Io`] if accepting from `listener` fails with an unrecoverable I/O error.
pub async fn serve_listener<F>(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    state: ServerState,
    shutdown: F,
) -> Result<(), ServerError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let router = build_router(state);
    let tls_acceptor = tls.map(tokio_rustls::TlsAcceptor::from);

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });

    let (close_tx, close_rx) = watch::channel(());

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let (tcp_stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => return Err(ServerError::Io(err)),
        };
        let _ = tcp_stream.set_nodelay(true);

        let router = router.clone();
        let acceptor = tls_acceptor.clone();
        let conn_shutdown = shutdown_rx.clone();
        let conn_close = close_rx.clone();

        tokio::spawn(async move {
            let _guard = conn_close;
            if let Some(acceptor) = acceptor {
                match acceptor.accept(tcp_stream).await {
                    Ok(tls_stream) => {
                        drive_connection(
                            TokioIo::new(tls_stream),
                            router,
                            peer_addr,
                            conn_shutdown,
                        )
                        .await;
                    }
                    Err(err) => {
                        tracing::debug!(%peer_addr, "TLS handshake failed: {err}");
                    }
                }
            } else {
                drive_connection(TokioIo::new(tcp_stream), router, peer_addr, conn_shutdown).await;
            }
        });
    }

    drop(close_rx);
    drop(listener);
    close_tx.closed().await;
    Ok(())
}

/// Handle to a running in-process `dvalind` server instance (used by integration tests and `dvalin-sim`).
#[derive(Debug)]
pub struct ServerHandle {
    addr: SocketAddr,
    tls_enabled: bool,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<JoinHandle<Result<(), ServerError>>>,
}

impl ServerHandle {
    /// Binds to `addr` and spawns a background server task serving `state`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Io`] if binding `addr` or querying `local_addr` fails.
    pub async fn spawn(
        addr: SocketAddr,
        tls: Option<Arc<rustls::ServerConfig>>,
        state: ServerState,
    ) -> Result<Self, ServerError> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let tls_enabled = tls.is_some();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let join_handle = tokio::spawn(async move {
            serve_listener(listener, tls, state, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        Ok(Self {
            addr: local_addr,
            tls_enabled,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        })
    }

    /// Spawns a background server bound to `127.0.0.1:0` (ephemeral loopback port).
    ///
    /// # Errors
    ///
    /// Propagates listener bind errors from [`ServerHandle::spawn`].
    pub async fn spawn_test_server(
        tls: Option<Arc<rustls::ServerConfig>>,
        state: ServerState,
    ) -> Result<Self, ServerError> {
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
        Self::spawn(loopback, tls, state).await
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns `true` if the server was started with `rustls` TLS enabled.
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        self.tls_enabled
    }

    /// Returns the base `https://` or `http://` URL targeting this server.
    #[must_use]
    pub fn base_url(&self) -> String {
        let scheme = if self.tls_enabled { "https" } else { "http" };
        format!("{scheme}://{}", self.addr)
    }

    /// Signals graceful shutdown and awaits the background server task.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if joining the server task fails or propagates any
    /// error returned by [`serve_listener`].
    pub async fn shutdown(mut self) -> Result<(), ServerError> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            handle.await.map_err(|err| {
                ServerError::Internal(format!("server task join failed: {err}"))
            })??;
        }
        Ok(())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{current_epoch_ms, encode_bearer_token, generate_keypair, mint_scoped_token};
    use crate::tls::{ensure_rustls_provider, generate_self_signed_tls, load_rustls_server_config};
    use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
    use dvalin_core::CapabilityScope;
    use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};

    type BoxError = Box<dyn std::error::Error>;

    #[tokio::test]
    async fn health_probe_and_cas_put_verifies_blake3_over_tls_http2() -> Result<(), BoxError> {
        ensure_rustls_provider();
        let dir = tempfile::tempdir()?;
        let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
            dir.path().join("cas"),
        ))?);
        let store = Arc::new(
            SqliteMetadataStore::open(SqliteStoreConfig::new(dir.path().join("meta.db"))).await?,
        );
        let issuer = generate_keypair();
        let subject = generate_keypair();
        let auth = Arc::new(AuthVerifier::new().with_issuer(issuer.public_key()));
        let bundle = generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
        let tls = load_rustls_server_config(bundle.cert_pem.as_bytes(), bundle.key_pem.as_bytes())?;

        let server =
            ServerHandle::spawn_test_server(Some(tls), ServerState::new(cas, store, auth)).await?;
        let cert = reqwest::Certificate::from_pem(bundle.cert_pem.as_bytes())?;
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .add_root_certificate(cert)
            .build()?;

        let health_resp = client
            .get(format!("{}/v1/health", server.base_url()))
            .send()
            .await?;
        assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(health_resp.version(), reqwest::Version::HTTP_2);
        let health_json: serde_json::Value = serde_json::from_slice(&health_resp.bytes().await?)?;
        assert_eq!(health_json["status"], "ok");
        assert_eq!(health_json["version"], 1);

        let repo = RepoId::parse("dvalin")?;
        let now = current_epoch_ms();
        let token = mint_scoped_token(
            &issuer,
            ActorId::parse("authority:local")?,
            ActorId::parse("agent:cas-tester")?,
            subject.public_key(),
            CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Write])),
            now,
            now + 60_000,
        )?;
        let bearer = encode_bearer_token(&token)?;

        // Tampered blob bytes must fail BLAKE3 verification with 422 before persistence.
        let claimed_id = ObjectId::Blob(BlobId::hash_bytes(b"expected-content"));
        let bad_frames = vec![
            CasStreamFrame::Header {
                id: claimed_id,
                uncompressed_size: 10,
                encoding: ObjectEncoding::Raw,
            },
            CasStreamFrame::Chunk {
                id: claimed_id,
                chunk_index: 0,
                data: b"tampered!!".to_vec(),
            },
            CasStreamFrame::EndOfObject { id: claimed_id },
            CasStreamFrame::Done { object_count: 1 },
        ];
        let bad_resp = client
            .post(format!("{}/v1/cas/put-batch", server.base_url()))
            .bearer_auth(&bearer)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&bad_frames)?)
            .send()
            .await?;
        assert_eq!(bad_resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

        server.shutdown().await?;
        Ok(())
    }
}
