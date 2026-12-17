//! `HTTP/2` + `rustls` transport router, listener loop, and `CAS` batch endpoints.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, Request, State};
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
    CasStreamFrame, ClaimedForgeJob, CommitRequest, CommitResponse, ForgeJobClaimRequest,
    ForgeJobClaimResponse, ForgeJobCompleteRequest, ForgeJobHeartbeatRequest, ForgeJobRecord,
    ForgeJobSpec, ForgeJobStatus, ForgeJobSubmitRequest, ForgeJobSubmitResponse,
    ForgeTargetOutcome, GetBatchRequest, HasManyRequest, HasManyResponse, LandRequest,
    LandResponse, MergeRequest, MergeResponse, ObjectEncoding, POP_SIGNATURE_HEADER,
    POP_TIMESTAMP_HEADER, PutBatchResponse, RebaseRequest, SignedCapabilityToken,
};
use dvalin_store::{NewForgeJob, SqliteMetadataStore, StoredForgeJob};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, oneshot, watch};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;

use crate::audit::{record_audit_best_effort, record_audit_event};
use crate::auth::{AuthVerifier, checked_epoch_ms, extract_bearer_from_header};
use crate::error::{ApiJson, ServerError};
use crate::ops::ServerMetrics;

const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Maximum object digest count accepted in a single `POST /v1/cas/has-many` request.
pub const MAX_HAS_MANY_IDS: usize = 10_000;

/// Maximum object digest count accepted in a single `POST /v1/cas/get-batch` request.
pub const MAX_GET_BATCH_IDS: usize = 1_000;

/// Maximum number of objects accepted in a single `POST /v1/cas/put-batch` stream.
pub const MAX_PUT_BATCH_OBJECTS: usize = 2_000;

const MAX_FORGE_CLAIM_BATCH: usize = 64;
const MAX_FORGE_LEASE_SECS: u64 = 86_400;
const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 512;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
const UNAUTH_AUDIT_BURST: u64 = 32;
const UNAUTH_AUDIT_WINDOW: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct UnauthAuditWindow {
    window_start: Instant,
    count_in_window: u64,
}

#[derive(Debug)]
struct UnauthAuditLimiter {
    inner: std::sync::Mutex<UnauthAuditWindow>,
    max_per_window: u64,
    window: Duration,
}

impl UnauthAuditLimiter {
    fn new(max_per_window: u64, window: Duration) -> Self {
        Self {
            inner: std::sync::Mutex::new(UnauthAuditWindow {
                window_start: Instant::now(),
                count_in_window: 0,
            }),
            max_per_window,
            window,
        }
    }

    fn try_acquire(&self) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        let now = Instant::now();
        if now.duration_since(guard.window_start) >= self.window {
            guard.window_start = now;
            guard.count_in_window = 0;
        }
        if guard.count_in_window >= self.max_per_window {
            return false;
        }
        guard.count_in_window = guard.count_in_window.saturating_add(1);
        true
    }
}

/// Request payload for `POST /v1/auth/revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeTokenRequest {
    /// Capability token identifier (`token_id`) to revoke.
    pub token_id: String,
    /// Optional repository context for authorization/audit (defaults to the caller token's repo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<RepoId>,
    /// Optional human-readable revocation reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response payload returned by `POST /v1/auth/revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeTokenResponse {
    /// Revoked capability token identifier.
    pub token_id: String,
    /// Server Unix epoch timestamp in milliseconds when revocation was persisted.
    pub revoked_at_ms: i64,
}

/// Coordinator operation result bundled with the updated queued job count for metrics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgeQueueSnapshot<T> {
    /// Primary operation return value.
    pub value: T,
    /// Current count of queued jobs waiting for worker claim.
    pub queued_depth: u64,
}

/// Coordinator abstraction backing the `v1` Forge job submission, lease claim, heartbeat, and
/// completion endpoints.
#[async_trait]
pub trait ForgeJobCoordinator: Send + Sync {
    /// Enqueues a new Forge job from `spec`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on serialization or backing store failure.
    async fn enqueue_job(
        &self,
        spec: ForgeJobSpec,
        now_ms: i64,
    ) -> Result<ForgeQueueSnapshot<ForgeJobRecord>, ServerError>;

    /// Looks up a Forge job by `job_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on backing store or deserialization failure.
    async fn get_job(&self, job_id: &str) -> Result<Option<ForgeJobRecord>, ServerError>;

    /// Atomically claims up to `max_jobs` queued (or lease-expired) jobs for `worker_id`.
    ///
    /// When `repo_filter` is `Some(repo)`, restricts claims strictly to jobs owned by `repo`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on invalid arguments or backing store failure.
    async fn claim_jobs(
        &self,
        worker_id: &str,
        repo_filter: Option<&RepoId>,
        max_jobs: usize,
        lease_ms: i64,
        now_ms: i64,
    ) -> Result<ForgeQueueSnapshot<Vec<ClaimedForgeJob>>, ServerError>;

    /// Extends an active Forge job lease matching `(job_id, worker_id, lease_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on backing store or deserialization failure.
    async fn heartbeat_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_id: &str,
        new_expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<Option<ForgeJobRecord>, ServerError>;

    /// Transitions an active Forge job to a terminal state when `(worker_id, lease_id)` matches.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on invalid status, serialization, or backing store failure.
    async fn complete_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_id: &str,
        req: &ForgeJobCompleteRequest,
        now_ms: i64,
    ) -> Result<Option<ForgeQueueSnapshot<ForgeJobRecord>>, ServerError>;
}

fn generate_forge_job_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    format!("job_{}", hex::encode(bytes))
}

#[derive(Default, Debug)]
struct InMemoryForgeQueueState {
    jobs: BTreeMap<String, ForgeJobRecord>,
    order: VecDeque<String>,
    lease_seq: u64,
}

impl InMemoryForgeQueueState {
    fn reap_expired(&mut self, now_ms: i64) {
        for job in self.jobs.values_mut() {
            if job.status == ForgeJobStatus::Running
                && job
                    .lease_expires_at_ms
                    .is_some_and(|expires_at| expires_at <= now_ms)
            {
                job.status = ForgeJobStatus::Queued;
                job.worker_id = None;
                job.lease_id = None;
                job.lease_expires_at_ms = None;
                job.updated_at_ms = now_ms;
            }
        }
    }

    fn queued_depth(&self) -> u64 {
        let count = self
            .jobs
            .values()
            .filter(|job| job.status == ForgeJobStatus::Queued)
            .count();
        u64::try_from(count).unwrap_or(u64::MAX)
    }
}

/// Thread-safe in-memory [`ForgeJobCoordinator`] fallback used by [`ServerState::new`].
#[derive(Debug, Default)]
pub struct InMemoryForgeQueue {
    inner: AsyncMutex<InMemoryForgeQueueState>,
}

impl InMemoryForgeQueue {
    /// Creates an empty [`InMemoryForgeQueue`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ForgeJobCoordinator for InMemoryForgeQueue {
    async fn enqueue_job(
        &self,
        spec: ForgeJobSpec,
        now_ms: i64,
    ) -> Result<ForgeQueueSnapshot<ForgeJobRecord>, ServerError> {
        let mut guard = self.inner.lock().await;
        let job_id = generate_forge_job_id();
        let record = ForgeJobRecord {
            job_id: job_id.clone(),
            spec,
            status: ForgeJobStatus::Queued,
            worker_id: None,
            lease_id: None,
            lease_expires_at_ms: None,
            outcomes: Vec::new(),
            error: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        guard.jobs.insert(job_id.clone(), record.clone());
        guard.order.push_back(job_id);
        let queued_depth = guard.queued_depth();
        Ok(ForgeQueueSnapshot {
            value: record,
            queued_depth,
        })
    }

    async fn get_job(&self, job_id: &str) -> Result<Option<ForgeJobRecord>, ServerError> {
        let guard = self.inner.lock().await;
        Ok(guard.jobs.get(job_id).cloned())
    }

    async fn claim_jobs(
        &self,
        worker_id: &str,
        repo_filter: Option<&RepoId>,
        max_jobs: usize,
        lease_ms: i64,
        now_ms: i64,
    ) -> Result<ForgeQueueSnapshot<Vec<ClaimedForgeJob>>, ServerError> {
        let mut guard = self.inner.lock().await;
        guard.reap_expired(now_ms);

        if max_jobs == 0 {
            return Ok(ForgeQueueSnapshot {
                value: Vec::new(),
                queued_depth: guard.queued_depth(),
            });
        }

        let expires_at_ms = now_ms.saturating_add(lease_ms.max(1));
        let mut candidate_ids = Vec::new();
        for job_id in &guard.order {
            if candidate_ids.len() >= max_jobs {
                break;
            }
            if let Some(job) = guard.jobs.get(job_id)
                && job.status == ForgeJobStatus::Queued
                && repo_filter.is_none_or(|repo| &job.spec.repo == repo)
            {
                candidate_ids.push(job_id.clone());
            }
        }

        let mut claimed = Vec::with_capacity(candidate_ids.len());
        for job_id in candidate_ids {
            guard.lease_seq = guard.lease_seq.saturating_add(1);
            let lease_id = format!("lease-{now_ms}-{}", guard.lease_seq);
            if let Some(job) = guard.jobs.get_mut(&job_id) {
                job.status = ForgeJobStatus::Running;
                job.worker_id = Some(worker_id.to_owned());
                job.lease_id = Some(lease_id.clone());
                job.lease_expires_at_ms = Some(expires_at_ms);
                job.updated_at_ms = now_ms;
                claimed.push(ClaimedForgeJob {
                    job_id,
                    lease_id,
                    lease_expires_at_ms: expires_at_ms,
                    spec: job.spec.clone(),
                });
            }
        }

        let queued_depth = guard.queued_depth();
        Ok(ForgeQueueSnapshot {
            value: claimed,
            queued_depth,
        })
    }

    async fn heartbeat_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_id: &str,
        new_expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<Option<ForgeJobRecord>, ServerError> {
        let mut guard = self.inner.lock().await;
        let Some(job) = guard.jobs.get_mut(job_id) else {
            return Ok(None);
        };
        if job.status != ForgeJobStatus::Running
            || job.worker_id.as_deref() != Some(worker_id)
            || job.lease_id.as_deref() != Some(lease_id)
        {
            return Ok(None);
        }
        job.lease_expires_at_ms = Some(new_expires_at_ms);
        job.updated_at_ms = now_ms;
        Ok(Some(job.clone()))
    }

    async fn complete_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_id: &str,
        req: &ForgeJobCompleteRequest,
        now_ms: i64,
    ) -> Result<Option<ForgeQueueSnapshot<ForgeJobRecord>>, ServerError> {
        let mut guard = self.inner.lock().await;
        let updated_record = {
            let Some(job) = guard.jobs.get_mut(job_id) else {
                return Ok(None);
            };
            if job.status != ForgeJobStatus::Running
                || job.worker_id.as_deref() != Some(worker_id)
                || job.lease_id.as_deref() != Some(lease_id)
            {
                return Ok(None);
            }
            job.status = req.status;
            job.outcomes.clone_from(&req.outcomes);
            job.error.clone_from(&req.error);
            job.lease_expires_at_ms = None;
            job.updated_at_ms = now_ms;
            job.clone()
        };
        guard.reap_expired(now_ms);
        let queued_depth = guard.queued_depth();
        Ok(Some(ForgeQueueSnapshot {
            value: updated_record,
            queued_depth,
        }))
    }
}

#[derive(Default, Serialize, Deserialize)]
struct StoredForgeJobResult {
    #[serde(default)]
    outcomes: Vec<ForgeTargetOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn parse_forge_job_status(raw: &str) -> Result<ForgeJobStatus, ServerError> {
    match raw {
        "queued" => Ok(ForgeJobStatus::Queued),
        "running" => Ok(ForgeJobStatus::Running),
        "passed" => Ok(ForgeJobStatus::Passed),
        "failed" => Ok(ForgeJobStatus::Failed),
        "cancelled" => Ok(ForgeJobStatus::Cancelled),
        other => Err(ServerError::Internal(format!(
            "corrupt forge job status `{other}`"
        ))),
    }
}

fn forge_terminal_status_str(status: ForgeJobStatus) -> Result<&'static str, ServerError> {
    match status {
        ForgeJobStatus::Passed => Ok("passed"),
        ForgeJobStatus::Failed => Ok("failed"),
        ForgeJobStatus::Cancelled => Ok("cancelled"),
        ForgeJobStatus::Queued | ForgeJobStatus::Running => Err(ServerError::InvalidRequest(
            "forge job completion status must be `passed`, `failed`, or `cancelled`".to_owned(),
        )),
    }
}

fn stored_job_to_record(stored: StoredForgeJob) -> Result<ForgeJobRecord, ServerError> {
    let spec: ForgeJobSpec = serde_json::from_str(&stored.spec_json).map_err(|err| {
        ServerError::Internal(format!(
            "corrupt forge job spec JSON for `{}`: {err}",
            stored.job_id
        ))
    })?;
    let status = parse_forge_job_status(&stored.status)?;
    let result: StoredForgeJobResult = match stored.result_json {
        Some(raw) => serde_json::from_str(&raw).map_err(|err| {
            ServerError::Internal(format!(
                "corrupt forge job result JSON for `{}`: {err}",
                stored.job_id
            ))
        })?,
        None => StoredForgeJobResult::default(),
    };
    Ok(ForgeJobRecord {
        job_id: stored.job_id,
        spec,
        status,
        worker_id: stored.worker_id,
        lease_id: stored.lease_id,
        lease_expires_at_ms: stored.lease_expires_at_ms,
        outcomes: result.outcomes,
        error: result.error,
        created_at_ms: stored.created_at_ms,
        updated_at_ms: stored.updated_at_ms,
    })
}

/// Persistent `SQLite`-backed [`ForgeJobCoordinator`] wired via
/// [`ServerState::with_sqlite_forge_queue`].
#[derive(Debug)]
pub struct SqliteForgeCoordinator {
    store: Arc<SqliteMetadataStore>,
    claim_lock: AsyncMutex<()>,
    depth_tracker: std::sync::Mutex<BTreeMap<String, (ForgeJobStatus, Option<i64>)>>,
}

impl SqliteForgeCoordinator {
    /// Wraps `store` as a persistent Forge job coordinator.
    #[must_use]
    pub fn new(store: Arc<SqliteMetadataStore>) -> Self {
        Self {
            store,
            claim_lock: AsyncMutex::new(()),
            depth_tracker: std::sync::Mutex::new(BTreeMap::new()),
        }
    }

    fn update_tracked_state(
        &self,
        job_id: &str,
        status: ForgeJobStatus,
        lease_expires_at_ms: Option<i64>,
        now_ms: i64,
    ) -> u64 {
        let Ok(mut guard) = self.depth_tracker.lock() else {
            return 0;
        };
        guard.insert(job_id.to_owned(), (status, lease_expires_at_ms));
        Self::count_queued(&guard, now_ms)
    }

    fn current_queued_depth(&self, now_ms: i64) -> u64 {
        let Ok(guard) = self.depth_tracker.lock() else {
            return 0;
        };
        Self::count_queued(&guard, now_ms)
    }

    fn count_queued(tracked: &BTreeMap<String, (ForgeJobStatus, Option<i64>)>, now_ms: i64) -> u64 {
        let count = tracked
            .values()
            .filter(|(status, expires)| {
                *status == ForgeJobStatus::Queued
                    || (*status == ForgeJobStatus::Running
                        && expires.is_some_and(|exp| exp <= now_ms))
            })
            .count();
        u64::try_from(count).unwrap_or(u64::MAX)
    }
}

#[async_trait]
impl ForgeJobCoordinator for SqliteForgeCoordinator {
    async fn enqueue_job(
        &self,
        spec: ForgeJobSpec,
        now_ms: i64,
    ) -> Result<ForgeQueueSnapshot<ForgeJobRecord>, ServerError> {
        let spec_json = serde_json::to_string(&spec).map_err(|err| {
            ServerError::Internal(format!("failed to serialize forge job spec: {err}"))
        })?;
        let job_id = generate_forge_job_id();
        let stored = self
            .store
            .enqueue_forge_job(NewForgeJob {
                job_id,
                repo: spec.repo,
                spec_json,
                created_at_ms: now_ms,
            })
            .await?;
        let record = stored_job_to_record(stored)?;
        let queued_depth = self.update_tracked_state(&record.job_id, record.status, None, now_ms);
        Ok(ForgeQueueSnapshot {
            value: record,
            queued_depth,
        })
    }

    async fn get_job(&self, job_id: &str) -> Result<Option<ForgeJobRecord>, ServerError> {
        let Some(stored) = self.store.get_forge_job(job_id).await? else {
            return Ok(None);
        };
        Ok(Some(stored_job_to_record(stored)?))
    }

    async fn claim_jobs(
        &self,
        worker_id: &str,
        repo_filter: Option<&RepoId>,
        max_jobs: usize,
        lease_ms: i64,
        now_ms: i64,
    ) -> Result<ForgeQueueSnapshot<Vec<ClaimedForgeJob>>, ServerError> {
        let _claim_guard = self.claim_lock.lock().await;
        if max_jobs == 0 {
            return Ok(ForgeQueueSnapshot {
                value: Vec::new(),
                queued_depth: self.current_queued_depth(now_ms),
            });
        }

        let fetch_limit = if repo_filter.is_some() {
            max_jobs.clamp(MAX_FORGE_CLAIM_BATCH, 256)
        } else {
            max_jobs
        };

        let raw_claimed = self
            .store
            .claim_forge_jobs(worker_id, fetch_limit, lease_ms, now_ms)
            .await?;

        let mut kept = Vec::new();
        for stored in raw_claimed {
            let matches_repo = repo_filter.is_none_or(|repo| &stored.repo == repo);
            if matches_repo && kept.len() < max_jobs {
                let record = stored_job_to_record(stored)?;
                let lease_id = record.lease_id.clone().ok_or_else(|| {
                    ServerError::Internal("claimed job missing lease_id".to_owned())
                })?;
                let lease_expires_at_ms = record.lease_expires_at_ms.ok_or_else(|| {
                    ServerError::Internal("claimed job missing lease_expires_at_ms".to_owned())
                })?;
                let _ = self.update_tracked_state(
                    &record.job_id,
                    ForgeJobStatus::Running,
                    Some(lease_expires_at_ms),
                    now_ms,
                );
                kept.push(ClaimedForgeJob {
                    job_id: record.job_id,
                    lease_id,
                    lease_expires_at_ms,
                    spec: record.spec,
                });
            } else if let Some(lease_id) = stored.lease_id.as_deref() {
                let _ = self
                    .store
                    .heartbeat_forge_job(
                        &stored.job_id,
                        worker_id,
                        lease_id,
                        now_ms.saturating_sub(1),
                        now_ms,
                    )
                    .await?;
                let _ =
                    self.update_tracked_state(&stored.job_id, ForgeJobStatus::Queued, None, now_ms);
            }
        }

        let queued_depth = self.current_queued_depth(now_ms);
        Ok(ForgeQueueSnapshot {
            value: kept,
            queued_depth,
        })
    }

    async fn heartbeat_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_id: &str,
        new_expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<Option<ForgeJobRecord>, ServerError> {
        let Some(stored) = self
            .store
            .heartbeat_forge_job(job_id, worker_id, lease_id, new_expires_at_ms, now_ms)
            .await?
        else {
            return Ok(None);
        };
        let record = stored_job_to_record(stored)?;
        let _ = self.update_tracked_state(
            &record.job_id,
            record.status,
            record.lease_expires_at_ms,
            now_ms,
        );
        Ok(Some(record))
    }

    async fn complete_job(
        &self,
        job_id: &str,
        worker_id: &str,
        lease_id: &str,
        req: &ForgeJobCompleteRequest,
        now_ms: i64,
    ) -> Result<Option<ForgeQueueSnapshot<ForgeJobRecord>>, ServerError> {
        let status_str = forge_terminal_status_str(req.status)?;
        let result_json = serde_json::to_string(&StoredForgeJobResult {
            outcomes: req.outcomes.clone(),
            error: req.error.clone(),
        })
        .map_err(|err| {
            ServerError::Internal(format!("failed to serialize forge job result: {err}"))
        })?;

        let Some(stored) = self
            .store
            .complete_forge_job(
                job_id,
                worker_id,
                lease_id,
                status_str,
                Some(&result_json),
                now_ms,
            )
            .await?
        else {
            return Ok(None);
        };
        let record = stored_job_to_record(stored)?;
        let queued_depth = self.update_tracked_state(&record.job_id, record.status, None, now_ms);
        Ok(Some(ForgeQueueSnapshot {
            value: record,
            queued_depth,
        }))
    }
}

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
    /// Forge job queue coordinator (`InMemoryForgeQueue` by default, or `SqliteForgeCoordinator`).
    pub forge_jobs: Arc<dyn ForgeJobCoordinator>,
    unauth_audit_limiter: Arc<UnauthAuditLimiter>,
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
    /// Creates a new [`ServerState`] from `cas`, `store`, and `auth`, defaulting to an
    /// [`InMemoryForgeQueue`] coordinator.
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
            forge_jobs: Arc::new(InMemoryForgeQueue::new()),
            unauth_audit_limiter: Arc::new(UnauthAuditLimiter::new(
                UNAUTH_AUDIT_BURST,
                UNAUTH_AUDIT_WINDOW,
            )),
        }
    }

    /// Overrides the shared [`ServerMetrics`] registry attached to this [`ServerState`].
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<ServerMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Configures a persistent `SQLite`-backed Forge coordinator queue ([`SqliteForgeCoordinator`]).
    #[must_use]
    pub fn with_sqlite_forge_queue(mut self, sqlite_store: Arc<SqliteMetadataStore>) -> Self {
        self.forge_jobs = Arc::new(SqliteForgeCoordinator::new(sqlite_store));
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

async fn audit_and_unauth(
    state: &ServerState,
    route: &str,
    reason: String,
    claimed_subject: Option<&ActorId>,
    token_id: Option<&str>,
) -> ServerError {
    if state.unauth_audit_limiter.try_acquire() {
        record_audit_best_effort(
            &*state.store,
            None,
            &anonymous_actor(),
            "auth.unauthenticated",
            json!({
                "route": route,
                "claimed_subject": claimed_subject,
                "token_id": token_id,
                "reason": reason,
            }),
        )
        .await;
    }
    ServerError::Unauthenticated(reason)
}

fn extract_optional_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, ServerError> {
    let Some(val) = headers.get(name) else {
        return Ok(None);
    };
    let s = val.to_str().map_err(|_| {
        ServerError::Unauthenticated(format!("header `{name}` is not valid ASCII/UTF-8"))
    })?;
    Ok(Some(s))
}

/// Request-parts extractor that validates the `Authorization: Bearer` `Ed25519` capability token,
/// revocation status, and optional/required `Ed25519` proof-of-possession headers before parsing
/// request bodies.
pub(crate) struct VerifiedToken(pub(crate) SignedCapabilityToken);

impl FromRequestParts<ServerState> for VerifiedToken {
    type Rejection = ServerError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ServerState,
    ) -> Result<Self, Self::Rejection> {
        let route = parts.uri.path().to_owned();
        let Some(auth_header) = parts.headers.get(AUTHORIZATION) else {
            return Err(audit_and_unauth(
                state,
                &route,
                "missing Authorization header".to_owned(),
                None,
                None,
            )
            .await);
        };

        let Ok(header_str) = auth_header.to_str() else {
            return Err(audit_and_unauth(
                state,
                &route,
                "Authorization header is not valid ASCII/UTF-8".to_owned(),
                None,
                None,
            )
            .await);
        };

        let token = match extract_bearer_from_header(header_str) {
            Ok(tok) => tok,
            Err(err) => {
                return Err(audit_and_unauth(state, &route, err.to_string(), None, None).await);
            }
        };

        if let Err(err) = state.auth.verify_token(&token) {
            return Err(audit_and_unauth(
                state,
                &route,
                err.to_string(),
                Some(&token.payload.subject),
                Some(&token.payload.token_id),
            )
            .await);
        }

        if state
            .store
            .is_token_revoked(&token.payload.token_id)
            .await?
        {
            return Err(audit_and_unauth(
                state,
                &route,
                format!(
                    "capability token `{}` has been revoked",
                    token.payload.token_id
                ),
                Some(&token.payload.subject),
                Some(&token.payload.token_id),
            )
            .await);
        }

        let pop_ts = match extract_optional_header(&parts.headers, POP_TIMESTAMP_HEADER) {
            Ok(v) => v,
            Err(err) => {
                return Err(audit_and_unauth(
                    state,
                    &route,
                    err.to_string(),
                    Some(&token.payload.subject),
                    Some(&token.payload.token_id),
                )
                .await);
            }
        };
        let pop_sig = match extract_optional_header(&parts.headers, POP_SIGNATURE_HEADER) {
            Ok(v) => v,
            Err(err) => {
                return Err(audit_and_unauth(
                    state,
                    &route,
                    err.to_string(),
                    Some(&token.payload.subject),
                    Some(&token.payload.token_id),
                )
                .await);
            }
        };
        if let Err(err) =
            state
                .auth
                .verify_pop(&token, parts.method.as_str(), &route, pop_ts, pop_sig)
        {
            return Err(audit_and_unauth(
                state,
                &route,
                err.to_string(),
                Some(&token.payload.subject),
                Some(&token.payload.token_id),
            )
            .await);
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

async fn authorize_any_repo_permission(
    state: &ServerState,
    token: &SignedCapabilityToken,
    repo: &RepoId,
    permissions: &[Permission],
    route: &str,
) -> Result<(), ServerError> {
    state.auth.verify_token(token)?;
    let allowed = permissions
        .iter()
        .any(|perm| token.payload.scope.allows(repo, *perm, None));
    if !allowed {
        let err = ServerError::PermissionDenied(format!(
            "actor `{}` lacks required capability on `{repo}` for `{route}`",
            token.payload.subject
        ));
        record_audit_best_effort(
            &*state.store,
            Some(repo),
            &token.payload.subject,
            "auth.denied",
            json!({
                "route": route,
                "token_id": token.payload.token_id,
                "token_repo": token.payload.scope.repo,
                "target_repo": repo,
                "required_permissions": permissions,
                "reason": err.to_string(),
            }),
        )
        .await;
        return Err(err);
    }
    Ok(())
}

async fn metrics_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
) -> Result<impl IntoResponse, ServerError> {
    let repo = token.payload.scope.repo.clone();
    authorize_any_repo_permission(
        &state,
        &token,
        &repo,
        &[Permission::Worker, Permission::Admin],
        "/metrics",
    )
    .await?;

    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        state.metrics.render_prometheus(),
    ))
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

    if req.ids.len() > MAX_HAS_MANY_IDS {
        return Err(ServerError::InvalidRequest(format!(
            "has-many request exceeds MAX_HAS_MANY_IDS ({MAX_HAS_MANY_IDS})"
        )));
    }

    let cas_flags = state.cas.has_many(&req.ids).await?;
    let owned_flags = state.store.repo_owns_objects(&req.repo, &req.ids).await?;
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for ((id, exists), owned) in req.ids.iter().zip(cas_flags).zip(owned_flags) {
        if exists && owned {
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

enum VerifiedCasPayload {
    Blob(BlobId, Vec<u8>),
    Tree(TreeId, Tree),
}

impl VerifiedCasPayload {
    const fn id(&self) -> ObjectId {
        match self {
            Self::Blob(id, _) => ObjectId::Blob(*id),
            Self::Tree(id, _) => ObjectId::Tree(*id),
        }
    }
}

fn finish_and_verify_cas_object(
    pending_opt: Option<PendingCasObject>,
    expected_id: ObjectId,
) -> Result<VerifiedCasPayload, ServerError> {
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
    match pending.id {
        ObjectId::Blob(expected_blob) => {
            let actual = BlobId::hash_bytes(&pending.data);
            if actual != expected_blob {
                return Err(ServerError::HashMismatch {
                    expected: expected_blob.to_hex(),
                    actual: actual.to_hex(),
                });
            }
            Ok(VerifiedCasPayload::Blob(expected_blob, pending.data))
        }
        ObjectId::Tree(expected_tree) => {
            let actual = TreeId::hash_canonical(&pending.data);
            if actual != expected_tree {
                return Err(ServerError::HashMismatch {
                    expected: expected_tree.to_hex(),
                    actual: actual.to_hex(),
                });
            }
            let tree = Tree::from_canonical_bytes(&pending.data)?;
            let recomputed = tree.compute_id()?;
            if recomputed != expected_tree {
                return Err(ServerError::HashMismatch {
                    expected: expected_tree.to_hex(),
                    actual: recomputed.to_hex(),
                });
            }
            Ok(VerifiedCasPayload::Tree(expected_tree, tree))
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

fn parse_and_verify_cas_frames(
    frames: Vec<CasStreamFrame>,
) -> Result<(Vec<VerifiedCasPayload>, u64), ServerError> {
    let mut current: Option<PendingCasObject> = None;
    let mut objects_started = 0_usize;
    let mut completed_count = 0_u64;
    let mut saw_done = false;
    let mut bytes_received = 0_u64;
    let mut verified = Vec::new();
    let max_obj_bytes = u64::try_from(MAX_REQUEST_BODY_BYTES).unwrap_or(u64::MAX);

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
                if objects_started >= MAX_PUT_BATCH_OBJECTS {
                    return Err(ServerError::InvalidRequest(format!(
                        "put-batch stream exceeds MAX_PUT_BATCH_OBJECTS ({MAX_PUT_BATCH_OBJECTS})"
                    )));
                }
                if uncompressed_size > max_obj_bytes {
                    return Err(ServerError::InvalidRequest(format!(
                        "CAS object size {uncompressed_size} exceeds maximum {max_obj_bytes} bytes"
                    )));
                }
                if encoding != ObjectEncoding::Raw {
                    return Err(ServerError::InvalidRequest(
                        "only `raw` CAS transfer encoding is supported on put-batch".to_owned(),
                    ));
                }
                objects_started = objects_started.saturating_add(1);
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
                verified.push(finish_and_verify_cas_object(current.take(), id)?);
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

    Ok((verified, bytes_received))
}

async fn persist_missing_verified_objects(
    cas: &dyn CasStore,
    verified: Vec<VerifiedCasPayload>,
) -> Result<(Vec<ObjectId>, Vec<ObjectId>), ServerError> {
    if verified.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let all_ids: Vec<ObjectId> = verified.iter().map(VerifiedCasPayload::id).collect();
    let existing_flags = cas.has_many(&all_ids).await?;

    let mut stored = Vec::new();
    let mut deduplicated = Vec::new();
    let mut seen_new = HashSet::with_capacity(verified.len());
    let mut expected_blobs = Vec::new();
    let mut blob_payloads = Vec::new();
    let mut expected_trees = Vec::new();
    let mut tree_values = Vec::new();

    for (item, already_present) in verified.into_iter().zip(existing_flags) {
        let obj_id = item.id();
        if already_present || !seen_new.insert(obj_id) {
            deduplicated.push(obj_id);
            continue;
        }
        stored.push(obj_id);
        match item {
            VerifiedCasPayload::Blob(id, bytes) => {
                expected_blobs.push(id);
                blob_payloads.push(bytes);
            }
            VerifiedCasPayload::Tree(id, tree) => {
                expected_trees.push(id);
                tree_values.push(tree);
            }
        }
    }

    if !blob_payloads.is_empty() {
        let stored_blobs = cas.put_blobs_batch(&blob_payloads).await?;
        for (expected, actual) in expected_blobs.into_iter().zip(stored_blobs) {
            if actual != expected {
                return Err(ServerError::HashMismatch {
                    expected: expected.to_hex(),
                    actual: actual.to_hex(),
                });
            }
        }
    }

    if !tree_values.is_empty() {
        let stored_trees = cas.put_trees_batch(&tree_values).await?;
        for (expected, actual) in expected_trees.into_iter().zip(stored_trees) {
            if actual != expected {
                return Err(ServerError::HashMismatch {
                    expected: expected.to_hex(),
                    actual: actual.to_hex(),
                });
            }
        }
    }

    Ok((stored, deduplicated))
}

async fn ingest_cas_frames(
    cas: &dyn CasStore,
    frames: Vec<CasStreamFrame>,
) -> Result<PutBatchResponse, ServerError> {
    let (verified, bytes_received) = parse_and_verify_cas_frames(frames)?;
    let (stored, deduplicated) = persist_missing_verified_objects(cas, verified).await?;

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

    let mut owned_ids = Vec::with_capacity(response.stored.len() + response.deduplicated.len());
    owned_ids.extend(response.stored.iter().copied());
    owned_ids.extend(response.deduplicated.iter().copied());
    if !owned_ids.is_empty() {
        state
            .store
            .record_repo_objects(&repo, &owned_ids, checked_epoch_ms()?)
            .await?;
    }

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

    if req.ids.len() > MAX_GET_BATCH_IDS {
        return Err(ServerError::InvalidRequest(format!(
            "get-batch request exceeds MAX_GET_BATCH_IDS ({MAX_GET_BATCH_IDS})"
        )));
    }

    let owned_flags = state.store.repo_owns_objects(&req.repo, &req.ids).await?;
    for (id, owned) in req.ids.iter().zip(owned_flags) {
        if !owned {
            state.metrics.add_cas_misses(1);
            let entity = match id {
                ObjectId::Blob(_) => "blob",
                ObjectId::Tree(_) => "tree",
            };
            return Err(ServerError::NotFound {
                entity: entity.to_owned(),
                key: id.to_string(),
            });
        }
    }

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

async fn auth_revoke_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<RevokeTokenRequest>,
) -> Result<Json<RevokeTokenResponse>, ServerError> {
    let target_repo = req.repo.as_ref().unwrap_or(&token.payload.scope.repo);
    state
        .authorize(
            &token,
            target_repo,
            Permission::Admin,
            None,
            "/v1/auth/revoke",
        )
        .await?;

    let token_id = req.token_id.trim();
    if token_id.is_empty() {
        return Err(ServerError::InvalidRequest(
            "revoked token_id must not be empty".to_owned(),
        ));
    }

    let revoked_at_ms = checked_epoch_ms()?;
    state
        .store
        .revoke_token(token_id, revoked_at_ms, req.reason.as_deref())
        .await?;

    record_audit_event(
        &*state.store,
        Some(target_repo),
        &token.payload.subject,
        "auth.revoke",
        json!({
            "revoked_token_id": token_id,
            "reason": req.reason,
        }),
    )
    .await?;

    Ok(Json(RevokeTokenResponse {
        token_id: token_id.to_owned(),
        revoked_at_ms,
    }))
}

async fn forge_submit_job_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<ForgeJobSubmitRequest>,
) -> Result<(StatusCode, Json<ForgeJobSubmitResponse>), ServerError> {
    authorize_any_repo_permission(
        &state,
        &token,
        &req.spec.repo,
        &[
            Permission::Write,
            Permission::Land,
            Permission::Worker,
            Permission::Admin,
        ],
        "/v1/forge/jobs",
    )
    .await?;

    let now_ms = checked_epoch_ms()?;
    let snapshot = state.forge_jobs.enqueue_job(req.spec, now_ms).await?;
    state.metrics.set_forge_queue_depth(snapshot.queued_depth);

    record_audit_event(
        &*state.store,
        Some(&snapshot.value.spec.repo),
        &token.payload.subject,
        "forge.job.submit",
        json!({
            "job_id": snapshot.value.job_id,
            "target_ref": snapshot.value.spec.target_ref,
            "head_tree": snapshot.value.spec.head_tree,
            "trust_tier": snapshot.value.spec.trust_tier,
        }),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(ForgeJobSubmitResponse {
            job: snapshot.value,
        }),
    ))
}

async fn forge_get_job_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    Path(job_id): Path<String>,
) -> Result<Json<ForgeJobRecord>, ServerError> {
    if job_id.trim().is_empty() {
        return Err(ServerError::InvalidRequest(
            "forge job_id must not be empty".to_owned(),
        ));
    }
    let Some(job) = state.forge_jobs.get_job(&job_id).await? else {
        return Err(ServerError::NotFound {
            entity: "forge_job".to_owned(),
            key: job_id,
        });
    };
    authorize_any_repo_permission(
        &state,
        &token,
        &job.spec.repo,
        &[Permission::Read, Permission::Worker, Permission::Admin],
        "/v1/forge/jobs/{job_id}",
    )
    .await?;
    Ok(Json(job))
}

async fn forge_claim_jobs_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<ForgeJobClaimRequest>,
) -> Result<Json<ForgeJobClaimResponse>, ServerError> {
    let caller_repo = token.payload.scope.repo.clone();
    authorize_any_repo_permission(
        &state,
        &token,
        &caller_repo,
        &[Permission::Worker, Permission::Admin],
        "/v1/forge/jobs/claim",
    )
    .await?;

    let worker_id = req.worker_id.trim();
    if worker_id.is_empty() {
        return Err(ServerError::InvalidRequest(
            "worker_id must not be empty".to_owned(),
        ));
    }
    if req.lease_secs == 0 {
        return Err(ServerError::InvalidRequest(
            "lease_secs must be >= 1".to_owned(),
        ));
    }

    let max_jobs = req.max_jobs.min(MAX_FORGE_CLAIM_BATCH);
    let lease_ms = i64::try_from(
        req.lease_secs
            .min(MAX_FORGE_LEASE_SECS)
            .saturating_mul(1_000),
    )
    .unwrap_or(i64::MAX);
    let now_ms = checked_epoch_ms()?;
    let repo_filter = if token.payload.scope.permissions.contains(&Permission::Admin) {
        None
    } else {
        Some(&caller_repo)
    };

    let snapshot = state
        .forge_jobs
        .claim_jobs(worker_id, repo_filter, max_jobs, lease_ms, now_ms)
        .await?;
    state.metrics.set_forge_queue_depth(snapshot.queued_depth);

    if !snapshot.value.is_empty() {
        record_audit_event(
            &*state.store,
            repo_filter,
            &token.payload.subject,
            "forge.job.claim",
            json!({
                "worker_id": worker_id,
                "claimed": snapshot.value.iter().map(|j| &j.job_id).collect::<Vec<_>>(),
            }),
        )
        .await?;
    }

    Ok(Json(ForgeJobClaimResponse {
        jobs: snapshot.value,
    }))
}

async fn forge_heartbeat_job_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    Path(job_id): Path<String>,
    ApiJson(req): ApiJson<ForgeJobHeartbeatRequest>,
) -> Result<Json<ForgeJobRecord>, ServerError> {
    if job_id.trim().is_empty() || req.worker_id.trim().is_empty() || req.lease_id.trim().is_empty()
    {
        return Err(ServerError::InvalidRequest(
            "job_id, worker_id, and lease_id must not be empty".to_owned(),
        ));
    }
    if req.extend_secs == 0 {
        return Err(ServerError::InvalidRequest(
            "extend_secs must be >= 1".to_owned(),
        ));
    }

    let Some(existing) = state.forge_jobs.get_job(&job_id).await? else {
        return Err(ServerError::NotFound {
            entity: "forge_job".to_owned(),
            key: job_id,
        });
    };
    authorize_any_repo_permission(
        &state,
        &token,
        &existing.spec.repo,
        &[Permission::Worker, Permission::Admin],
        "/v1/forge/jobs/{job_id}/heartbeat",
    )
    .await?;

    let now_ms = checked_epoch_ms()?;
    let extend_ms = i64::try_from(
        req.extend_secs
            .min(MAX_FORGE_LEASE_SECS)
            .saturating_mul(1_000),
    )
    .unwrap_or(i64::MAX);
    let new_expires_at_ms = now_ms.saturating_add(extend_ms);

    let Some(updated) = state
        .forge_jobs
        .heartbeat_job(
            &job_id,
            req.worker_id.trim(),
            req.lease_id.trim(),
            new_expires_at_ms,
            now_ms,
        )
        .await?
    else {
        return Err(ServerError::Conflict {
            resource: format!("forge_job:{job_id}"),
            detail: "active lease mismatch or job is no longer running".to_owned(),
        });
    };

    Ok(Json(updated))
}

async fn forge_complete_job_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    Path(job_id): Path<String>,
    ApiJson(req): ApiJson<ForgeJobCompleteRequest>,
) -> Result<Json<ForgeJobRecord>, ServerError> {
    if job_id.trim().is_empty() || req.worker_id.trim().is_empty() || req.lease_id.trim().is_empty()
    {
        return Err(ServerError::InvalidRequest(
            "job_id, worker_id, and lease_id must not be empty".to_owned(),
        ));
    }
    let _ = forge_terminal_status_str(req.status)?;

    let Some(existing) = state.forge_jobs.get_job(&job_id).await? else {
        return Err(ServerError::NotFound {
            entity: "forge_job".to_owned(),
            key: job_id,
        });
    };
    authorize_any_repo_permission(
        &state,
        &token,
        &existing.spec.repo,
        &[Permission::Worker, Permission::Admin],
        "/v1/forge/jobs/{job_id}/complete",
    )
    .await?;

    let now_ms = checked_epoch_ms()?;
    let Some(snapshot) = state
        .forge_jobs
        .complete_job(
            &job_id,
            req.worker_id.trim(),
            req.lease_id.trim(),
            &req,
            now_ms,
        )
        .await?
    else {
        return Err(ServerError::Conflict {
            resource: format!("forge_job:{job_id}"),
            detail: "active lease mismatch or job already completed".to_owned(),
        });
    };

    state.metrics.set_forge_queue_depth(snapshot.queued_depth);
    record_audit_event(
        &*state.store,
        Some(&snapshot.value.spec.repo),
        &token.payload.subject,
        "forge.job.complete",
        json!({
            "job_id": snapshot.value.job_id,
            "worker_id": req.worker_id,
            "status": snapshot.value.status,
            "outcome_count": snapshot.value.outcomes.len(),
        }),
    )
    .await?;

    Ok(Json(snapshot.value))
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
        .route("/v1/auth/revoke", post(auth_revoke_handler))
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
        .route("/v1/forge/jobs", post(forge_submit_job_handler))
        .route("/v1/forge/jobs/claim", post(forge_claim_jobs_handler))
        .route("/v1/forge/jobs/{job_id}", get(forge_get_job_handler))
        .route(
            "/v1/forge/jobs/{job_id}/heartbeat",
            post(forge_heartbeat_job_handler),
        )
        .route(
            "/v1/forge/jobs/{job_id}/complete",
            post(forge_complete_job_handler),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            track_http_metrics,
        ))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(state)
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::TimedOut
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(23 | 24)) {
        return true;
    }
    false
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

    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(HTTP2_KEEP_ALIVE_INTERVAL))
        .keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT);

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
    let conn_sem = Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_CONNECTIONS));

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });

    let (close_tx, close_rx) = watch::channel(());
    let mut accept_backoff = ACCEPT_BACKOFF_MIN;

    loop {
        let permit = tokio::select! {
            res = Arc::clone(&conn_sem).acquire_owned() => match res {
                Ok(permit) => permit,
                Err(_) => break,
            },
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown_rx.changed() => {
                drop(permit);
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let (tcp_stream, peer_addr) = match accepted {
            Ok(pair) => {
                accept_backoff = ACCEPT_BACKOFF_MIN;
                pair
            }
            Err(err) if is_transient_accept_error(&err) => {
                drop(permit);
                tracing::warn!(
                    %err,
                    backoff_ms = accept_backoff.as_millis(),
                    "transient listener accept error; backing off"
                );
                tokio::select! {
                    () = tokio::time::sleep(accept_backoff) => {}
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                accept_backoff = (accept_backoff * 2).min(ACCEPT_BACKOFF_MAX);
                continue;
            }
            Err(err) => return Err(ServerError::Io(err)),
        };
        let _ = tcp_stream.set_nodelay(true);

        let router = router.clone();
        let acceptor = tls_acceptor.clone();
        let conn_shutdown = shutdown_rx.clone();
        let conn_close = close_rx.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let _guard = conn_close;
            if let Some(acceptor) = acceptor {
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp_stream)).await
                {
                    Ok(Ok(tls_stream)) => {
                        drive_connection(
                            TokioIo::new(tls_stream),
                            router,
                            peer_addr,
                            conn_shutdown,
                        )
                        .await;
                    }
                    Ok(Err(err)) => {
                        tracing::debug!(%peer_addr, "TLS handshake failed: {err}");
                    }
                    Err(_) => {
                        tracing::debug!(%peer_addr, "TLS handshake timed out");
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
            .no_proxy()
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

    #[test]
    fn transient_accept_errors_and_unauth_audit_limiter_behave_as_expected() {
        assert!(is_transient_accept_error(&std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset"
        )));
        assert!(is_transient_accept_error(&std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "aborted"
        )));
        assert!(is_transient_accept_error(&std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken"
        )));
        assert!(is_transient_accept_error(&std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "would block"
        )));
        #[cfg(unix)]
        {
            assert!(is_transient_accept_error(
                &std::io::Error::from_raw_os_error(24)
            ));
            assert!(is_transient_accept_error(
                &std::io::Error::from_raw_os_error(23)
            ));
        }
        assert!(!is_transient_accept_error(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied"
        )));

        let limiter = UnauthAuditLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire());
    }
}
