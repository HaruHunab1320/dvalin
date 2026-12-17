//! Coordinator and local-queue Forge job dispatch loop for `dvalin-worker` (`M6-C1`).
//!
//! [`WorkerDispatcher`] polls a `dvalind` coordinator over HTTP/2 + `rustls` (or a local
//! file-backed `--queue-dir`) for [`ClaimedForgeJob`] leases, synchronizes missing Merkle trees and
//! leaf blobs into local `CasStore`, loads `dvalin.toml` directly from `head_tree` (falling back
//! to operator `--config`), computes affected targets via [`AffectedPruner`], checks/records
//! trust-tier isolated [`ActionCache`] entries (`Main` vs `PullRequest`), executes cache misses in
//! [`WarmWorkerPool`] (capturing declared outputs before workspace cleanup), streams periodic
//! heartbeats, uploads stdio blobs via `/v1/cas/put-batch`, and reports terminal completion.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dvalin_cas::DEFAULT_CHUNK_SIZE;
use dvalin_core::{
    BlobId, CanonicalPath, CasStore, DvalinError, EntryKind, FileMode, ObjectId, RepoId, Tree,
    TreeId,
};
use dvalin_proto::v1::{
    ApiError, ApiErrorCode, CasStreamFrame, ClaimedForgeJob, ForgeJobClaimRequest,
    ForgeJobClaimResponse, ForgeJobCompleteRequest, ForgeJobHeartbeatRequest, ForgeJobSpec,
    ForgeJobStatus, ForgeTargetOutcome, GetBatchRequest, HasManyRequest, HasManyResponse,
    ObjectEncoding, PutBatchResponse, SignedCapabilityToken,
};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::oneshot;

use crate::action_cache::{ActionCache, ActionCacheError, CacheTrustTier};
use crate::bisect::{
    BisectError, CasObjectLookup, compute_tree_action_keys, load_target_graph_from_tree,
    make_pruner, resolve_target_env_layers,
};
use crate::error::ForgeError;
use crate::graph::{TargetGraph, TargetSpec};
use crate::sandbox::WorkerError;
use crate::worker::{WarmWorkerPool, WorkerJob, WorkerOutputCapture};

/// Default poll interval between coordinator/file-queue claim attempts.
pub const DEFAULT_WORKER_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default Forge job lease duration requested from `dvalind` in seconds.
pub const DEFAULT_JOB_LEASE_SECS: u64 = 120;

/// Default periodic heartbeat interval while executing a leased job.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Default strict operator environment variable allowlist ceiling for `dvalin-worker`.
pub const DEFAULT_OPERATOR_ENV_CEILING: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "RUSTUP_HOME",
    "CARGO_HOME",
];

const REPO_HEADER_NAME: &str = "x-dvalin-repo";
const SYNC_BATCH_SIZE: usize = 128;
const MAX_UPLOAD_FRAMES_PER_BATCH: usize = 2048;

/// Structured errors returned by [`CoordinatorClient`], [`LocalFileQueue`], and
/// [`WorkerDispatcher`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DispatcherError {
    /// Invalid coordinator URL, token format, queue layout, or missing manifest configuration.
    #[error("invalid dispatcher configuration: {0}")]
    InvalidConfig(String),

    /// Filesystem I/O failure reading certificates, tokens, or file-queue directories.
    #[error("dispatcher I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("dispatcher JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// HTTP/TLS transport failure communicating with `dvalind`.
    #[error("coordinator HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// Structured API error returned by `dvalind`.
    #[error("coordinator API error ({status}, {code:?}): {message}")]
    Api {
        /// HTTP status code returned by `dvalind`.
        status: u16,
        /// Structured `dvalin-proto` error code.
        code: ApiErrorCode,
        /// Server-provided error summary.
        message: String,
    },

    /// Core domain, Merkle tree, or CAS store error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Action cache error.
    #[error(transparent)]
    ActionCache(#[from] ActionCacheError),

    /// Worker pool or sandbox error.
    #[error(transparent)]
    Worker(#[from] WorkerError),

    /// Target manifest loading or bisection lookup error.
    #[error(transparent)]
    Bisect(Box<BisectError>),

    /// Forge graph or pruning error.
    #[error("forge configuration/pruning error: {0}")]
    Manifest(String),
}

impl From<BisectError> for DispatcherError {
    fn from(err: BisectError) -> Self {
        Self::Bisect(Box::new(err))
    }
}

/// Returns `true` if `key` matches dangerous ambient credential/secret environment variable
/// patterns that must be stripped before starting build/test jobs.
///
/// Matches (case-insensitively): `AWS_*`, `GITHUB_TOKEN`, `GH_TOKEN`, `DVALIN_TOKEN`,
/// `*SECRET*`, `*PASSWORD*`, `*PRIVATE_KEY*`, and `*API_KEY*`.
#[must_use]
pub fn is_dangerous_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("AWS_")
        || upper == "GITHUB_TOKEN"
        || upper == "GH_TOKEN"
        || upper == "DVALIN_TOKEN"
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("API_KEY")
}

/// Sanitizes an operator environment ceiling list by stripping empty/invalid names and any key
/// matching [`is_dangerous_env_key`], preserving order and deduplicating entries.
#[must_use]
pub fn sanitize_env_ceiling(keys: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(keys.len());
    let mut seen = BTreeSet::new();
    for raw in keys {
        let key = raw.trim();
        if key.is_empty() || key.contains('=') || key.contains('\0') || is_dangerous_env_key(key) {
            continue;
        }
        if seen.insert(key.to_owned()) {
            out.push(key.to_owned());
        }
    }
    out
}

/// Filters an iterator of OS environment entries, dropping any key matching
/// [`is_dangerous_env_key`].
#[must_use]
pub fn filter_safe_host_env<I, K, V>(vars: I) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    vars.into_iter()
        .filter_map(|(k, v)| {
            let key_lossy = k.as_ref().to_string_lossy();
            if is_dangerous_env_key(&key_lossy) {
                None
            } else {
                Some((k.as_ref().to_os_string(), v.as_ref().to_os_string()))
            }
        })
        .collect()
}

/// Parses bearer token material from raw hex (with optional `Bearer ` prefix), `dvalind
/// mint-token` JSON (`{"bearer": "..."}`), or serialized [`SignedCapabilityToken`] JSON.
///
/// # Errors
///
/// Returns [`DispatcherError::InvalidConfig`] if `raw` is empty, malformed JSON, or contains
/// characters invalid in an HTTP `Authorization` header.
pub fn parse_token_material(raw: &str) -> Result<String, DispatcherError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DispatcherError::InvalidConfig(
            "worker bearer token material is empty".to_owned(),
        ));
    }

    let extracted = if trimmed.starts_with('{') {
        let json_val: serde_json::Value = serde_json::from_str(trimmed)?;
        if let Some(bearer) = json_val.get("bearer").and_then(serde_json::Value::as_str) {
            strip_bearer_prefix(bearer).to_owned()
        } else {
            let signed: SignedCapabilityToken = serde_json::from_value(json_val)?;
            let serialized = serde_json::to_vec(&signed)?;
            encode_lower_hex(&serialized)
        }
    } else {
        strip_bearer_prefix(trimmed).to_owned()
    };

    let cleaned = extracted.trim().to_owned();
    if cleaned.is_empty() {
        return Err(DispatcherError::InvalidConfig(
            "parsed bearer token is empty".to_owned(),
        ));
    }

    let _ = HeaderValue::from_str(&format!("Bearer {cleaned}")).map_err(|err| {
        DispatcherError::InvalidConfig(format!(
            "bearer token contains invalid header characters: {err}"
        ))
    })?;
    Ok(cleaned)
}

/// Loads and parses a worker bearer capability token from `path`.
///
/// # Errors
///
/// Returns [`DispatcherError::Io`] if the file cannot be read, or
/// [`DispatcherError::InvalidConfig`] / [`DispatcherError::Json`] if the contents are malformed.
pub fn load_token_from_file(path: &Path) -> Result<String, DispatcherError> {
    let raw = fs::read_to_string(path)?;
    parse_token_material(&raw)
}

fn strip_bearer_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some((scheme, rest)) = trimmed.split_once(' ')
        && scheme.eq_ignore_ascii_case("bearer")
    {
        return rest.trim();
    }
    trimmed
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0f)]));
    }
    out
}

/// Connection configuration for [`CoordinatorClient`].
#[derive(Clone)]
pub struct CoordinatorClientConfig {
    /// Base URL of the `dvalind` coordinator (e.g., `https://127.0.0.1:8443`).
    pub base_url: String,
    /// Optional `Bearer` capability token string (`Permission::Worker` + repo `Read`/`Write`).
    pub token: Option<String>,
    /// Optional path to a custom PEM root CA certificate validating `dvalind`'s `rustls` server cert.
    pub ca_cert_path: Option<PathBuf>,
    /// HTTP request timeout.
    pub timeout: Duration,
}

impl fmt::Debug for CoordinatorClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinatorClientConfig")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert_path", &self.ca_cert_path)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl CoordinatorClientConfig {
    /// Creates a [`CoordinatorClientConfig`] targeting `base_url` with a 30-second timeout.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            token: None,
            ca_cert_path: None,
            timeout: Duration::from_secs(30),
        }
    }

    /// Sets the `Bearer` capability token string.
    #[must_use]
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    /// Sets a custom PEM root CA certificate path for `rustls` TLS verification.
    #[must_use]
    pub fn with_ca_cert_path(mut self, ca_cert_path: Option<PathBuf>) -> Self {
        self.ca_cert_path = ca_cert_path;
        self
    }

    /// Overrides the per-request HTTP timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Asynchronous HTTP/2 + `rustls` coordinator protocol client for `dvalin-worker`.
#[derive(Clone)]
pub struct CoordinatorClient {
    http: reqwest::Client,
    base_url: String,
    token: Option<String>,
}

impl fmt::Debug for CoordinatorClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinatorClient")
            .field("base_url", &self.base_url)
            .field("has_token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

impl CoordinatorClient {
    /// Constructs a [`CoordinatorClient`] using `rustls`, bypassing proxies on loopback addresses,
    /// and trusting an optional custom PEM CA certificate.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError::InvalidConfig`] if `base_url`, `token`, or PEM certificate bytes
    /// are malformed, [`DispatcherError::Io`] if `ca_cert_path` cannot be read, or
    /// [`DispatcherError::Http`] if client construction fails.
    pub fn new(config: CoordinatorClientConfig) -> Result<Self, DispatcherError> {
        let base_url = config.base_url.trim().trim_end_matches('/').to_owned();
        if base_url.is_empty()
            || (!base_url.starts_with("http://") && !base_url.starts_with("https://"))
        {
            return Err(DispatcherError::InvalidConfig(format!(
                "invalid coordinator URL `{}` (expected http:// or https://)",
                config.base_url
            )));
        }

        let parsed = reqwest::Url::parse(&base_url).map_err(|err| {
            DispatcherError::InvalidConfig(format!("malformed coordinator URL `{base_url}`: {err}"))
        })?;
        let Some(host) = parsed.host_str() else {
            return Err(DispatcherError::InvalidConfig(format!(
                "coordinator URL `{base_url}` must contain a host"
            )));
        };

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(config.timeout);

        if is_loopback_host(host) {
            builder = builder.no_proxy();
        }

        if let Some(ca_path) = &config.ca_cert_path {
            let pem_bytes = fs::read(ca_path)?;
            let cert = reqwest::Certificate::from_pem(&pem_bytes).map_err(|err| {
                DispatcherError::InvalidConfig(format!(
                    "invalid PEM CA certificate `{}`: {err}",
                    ca_path.display()
                ))
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let token = match config.token {
            Some(raw) if !raw.trim().is_empty() => Some(parse_token_material(&raw)?),
            _ => None,
        };

        let http = builder.build()?;
        Ok(Self {
            http,
            base_url,
            token,
        })
    }

    /// Returns the normalized coordinator base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Polls `POST /v1/forge/jobs/claim` to lease up to `req.max_jobs` queued jobs.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] on transport, HTTP API, or JSON decoding errors.
    pub async fn claim_jobs(
        &self,
        req: &ForgeJobClaimRequest,
    ) -> Result<ForgeJobClaimResponse, DispatcherError> {
        self.post_json("/v1/forge/jobs/claim", req).await
    }

    /// Extends the lease on an active job via `POST /v1/forge/jobs/{job_id}/heartbeat`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] on transport or HTTP API errors.
    pub async fn heartbeat_job(
        &self,
        job_id: &str,
        req: &ForgeJobHeartbeatRequest,
    ) -> Result<(), DispatcherError> {
        let route = format!("/v1/forge/jobs/{job_id}/heartbeat");
        let _ = self.post_json_unit(&route, req).await?;
        Ok(())
    }

    /// Reports terminal completion via `POST /v1/forge/jobs/{job_id}/complete`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] on transport or HTTP API errors.
    pub async fn complete_job(
        &self,
        job_id: &str,
        req: &ForgeJobCompleteRequest,
    ) -> Result<(), DispatcherError> {
        let route = format!("/v1/forge/jobs/{job_id}/complete");
        let _ = self.post_json_unit(&route, req).await?;
        Ok(())
    }

    /// Queries coordinator CAS presence via `POST /v1/cas/has-many`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] on transport, API, or JSON decoding errors.
    pub async fn has_many(&self, req: &HasManyRequest) -> Result<HasManyResponse, DispatcherError> {
        self.post_json("/v1/cas/has-many", req).await
    }

    /// Downloads CAS stream frames via `POST /v1/cas/get-batch`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] on transport, API, or JSON decoding errors.
    pub async fn get_batch(
        &self,
        req: &GetBatchRequest,
    ) -> Result<Vec<CasStreamFrame>, DispatcherError> {
        self.post_json("/v1/cas/get-batch", req).await
    }

    /// Uploads raw CAS stream frames to `POST /v1/cas/put-batch?repo={repo}`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] on transport, API, or JSON decoding errors.
    pub async fn put_batch(
        &self,
        repo: &RepoId,
        frames: &[CasStreamFrame],
    ) -> Result<PutBatchResponse, DispatcherError> {
        let payload = serde_json::to_vec(frames)?;
        let mut headers = self.auth_headers(true)?;
        let repo_header = HeaderName::from_static(REPO_HEADER_NAME);
        let repo_val = HeaderValue::from_str(repo.as_str()).map_err(|err| {
            DispatcherError::InvalidConfig(format!("invalid repo header `{repo}`: {err}"))
        })?;
        headers.insert(repo_header, repo_val);

        let url = format!("{}/v1/cas/put-batch?repo={repo}", self.base_url);
        let resp = self
            .http
            .post(url)
            .headers(headers)
            .body(payload)
            .send()
            .await?;
        let bytes = extract_ok_bytes(resp).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Recursively downloads any missing Merkle trees and leaf blobs under `root` from the
    /// coordinator into `cas` via `/v1/cas/has-many` and `/v1/cas/get-batch`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] if the server lacks required CAS objects, frame verification
    /// fails, or local CAS reads/writes fail.
    pub async fn sync_tree_into_cas(
        &self,
        repo: &RepoId,
        root: TreeId,
        cas: &dyn CasStore,
    ) -> Result<usize, DispatcherError> {
        let mut downloaded = 0usize;
        let mut pending_trees = VecDeque::from([root]);
        let mut seen_trees = BTreeSet::new();
        let mut all_blobs = BTreeSet::new();

        while !pending_trees.is_empty() {
            let mut batch_trees = Vec::with_capacity(SYNC_BATCH_SIZE);
            while batch_trees.len() < SYNC_BATCH_SIZE {
                let Some(next) = pending_trees.pop_front() else {
                    break;
                };
                if seen_trees.insert(next) {
                    batch_trees.push(next);
                }
            }
            if batch_trees.is_empty() {
                continue;
            }

            let obj_ids: Vec<ObjectId> = batch_trees.iter().copied().map(ObjectId::Tree).collect();
            downloaded += self
                .fetch_missing_objects(repo, &obj_ids, "cas_tree", cas)
                .await?;

            for tree_id in batch_trees {
                let tree = cas.get_tree(&tree_id).await?;
                collect_tree_children(&tree, &seen_trees, &mut pending_trees, &mut all_blobs)?;
            }
        }

        let blob_list: Vec<BlobId> = all_blobs.into_iter().collect();
        for chunk in blob_list.chunks(SYNC_BATCH_SIZE) {
            let obj_ids: Vec<ObjectId> = chunk.iter().copied().map(ObjectId::Blob).collect();
            downloaded += self
                .fetch_missing_objects(repo, &obj_ids, "cas_blob", cas)
                .await?;
        }

        Ok(downloaded)
    }

    async fn fetch_missing_objects(
        &self,
        repo: &RepoId,
        obj_ids: &[ObjectId],
        entity_label: &str,
        cas: &dyn CasStore,
    ) -> Result<usize, DispatcherError> {
        let local_present = cas.has_many(obj_ids).await?;
        let missing: Vec<ObjectId> = obj_ids
            .iter()
            .zip(local_present.iter())
            .filter_map(|(id, &present)| (!present).then_some(*id))
            .collect();
        if missing.is_empty() {
            return Ok(0);
        }

        let remote_check = self
            .has_many(&HasManyRequest {
                repo: repo.clone(),
                ids: missing.clone(),
            })
            .await?;
        if let Some(absent) = remote_check.missing.first() {
            return Err(DispatcherError::Core(DvalinError::NotFound {
                entity: entity_label.to_owned(),
                key: absent.to_hex(),
            }));
        }

        let frames = self
            .get_batch(&GetBatchRequest {
                repo: repo.clone(),
                ids: missing.clone(),
                preferred_encoding: ObjectEncoding::Raw,
            })
            .await?;
        decode_frames_into_cas(&frames, &missing, cas).await
    }

    /// Uploads any locally recorded blobs absent on the coordinator via `/v1/cas/has-many` and
    /// `/v1/cas/put-batch`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] if reading local CAS blobs or uploading frames fails.
    pub async fn upload_blobs_to_server(
        &self,
        repo: &RepoId,
        blob_ids: &[BlobId],
        cas: &dyn CasStore,
    ) -> Result<usize, DispatcherError> {
        let unique: BTreeSet<BlobId> = blob_ids.iter().copied().collect();
        if unique.is_empty() {
            return Ok(0);
        }

        let obj_ids: Vec<ObjectId> = unique.into_iter().map(ObjectId::Blob).collect();
        let has_res = self
            .has_many(&HasManyRequest {
                repo: repo.clone(),
                ids: obj_ids,
            })
            .await?;

        if has_res.missing.is_empty() {
            return Ok(0);
        }

        let mut uploaded = 0usize;
        let mut pending_frames = Vec::new();
        let mut pending_count = 0u64;

        for obj_id in has_res.missing {
            let ObjectId::Blob(blob_id) = obj_id else {
                continue;
            };
            let bytes = cas.get_blob(&blob_id).await?;
            let size = u64::try_from(bytes.len()).map_err(|_| {
                DispatcherError::InvalidConfig(format!("blob {blob_id} exceeds u64::MAX"))
            })?;

            pending_frames.push(CasStreamFrame::Header {
                id: obj_id,
                uncompressed_size: size,
                encoding: ObjectEncoding::Raw,
            });
            for (idx, chunk) in bytes.chunks(DEFAULT_CHUNK_SIZE).enumerate() {
                let chunk_index = u32::try_from(idx).map_err(|_| {
                    DispatcherError::InvalidConfig("CAS chunk index exceeds u32::MAX".to_owned())
                })?;
                pending_frames.push(CasStreamFrame::Chunk {
                    id: obj_id,
                    chunk_index,
                    data: chunk.to_vec(),
                });
            }
            pending_frames.push(CasStreamFrame::EndOfObject { id: obj_id });
            pending_count = pending_count.saturating_add(1);
            uploaded += 1;

            if pending_frames.len() >= MAX_UPLOAD_FRAMES_PER_BATCH {
                pending_frames.push(CasStreamFrame::Done {
                    object_count: pending_count,
                });
                let _ = self.put_batch(repo, &pending_frames).await?;
                pending_frames.clear();
                pending_count = 0;
            }
        }

        if pending_count > 0 {
            pending_frames.push(CasStreamFrame::Done {
                object_count: pending_count,
            });
            let _ = self.put_batch(repo, &pending_frames).await?;
        }

        Ok(uploaded)
    }

    fn auth_headers(&self, json_body: bool) -> Result<HeaderMap, DispatcherError> {
        let mut headers = HeaderMap::new();
        if json_body {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        if let Some(token) = &self.token {
            let value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|err| {
                DispatcherError::InvalidConfig(format!(
                    "bearer token contains invalid header characters: {err}"
                ))
            })?;
            headers.insert(AUTHORIZATION, value);
        }
        Ok(headers)
    }

    async fn post_json<Req: Serialize + ?Sized, Res: serde::de::DeserializeOwned>(
        &self,
        route: &str,
        body: &Req,
    ) -> Result<Res, DispatcherError> {
        let bytes = self.post_json_unit(route, body).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn post_json_unit<Req: Serialize + ?Sized>(
        &self,
        route: &str,
        body: &Req,
    ) -> Result<Vec<u8>, DispatcherError> {
        let payload = serde_json::to_vec(body)?;
        let headers = self.auth_headers(true)?;
        let url = format!("{}{}", self.base_url, route);
        let resp = self
            .http
            .post(url)
            .headers(headers)
            .body(payload)
            .send()
            .await?;
        extract_ok_bytes(resp).await
    }
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    clean.eq_ignore_ascii_case("localhost")
        || clean
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

async fn extract_ok_bytes(resp: reqwest::Response) -> Result<Vec<u8>, DispatcherError> {
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if status.is_success() {
        return Ok(bytes.to_vec());
    }

    let status_u16 = status.as_u16();
    if let Ok(api_err) = serde_json::from_slice::<ApiError>(&bytes) {
        return Err(DispatcherError::Api {
            status: status_u16,
            code: api_err.code,
            message: api_err.message,
        });
    }

    let fallback = String::from_utf8_lossy(&bytes).trim().to_owned();
    let message = if fallback.is_empty() {
        format!("HTTP {status}")
    } else {
        fallback
    };
    Err(DispatcherError::Api {
        status: status_u16,
        code: http_status_to_error_code(status_u16),
        message,
    })
}

const fn http_status_to_error_code(status: u16) -> ApiErrorCode {
    match status {
        400 => ApiErrorCode::InvalidRequest,
        401 => ApiErrorCode::Unauthenticated,
        403 => ApiErrorCode::PermissionDenied,
        404 => ApiErrorCode::NotFound,
        409 => ApiErrorCode::Conflict,
        _ => ApiErrorCode::Internal,
    }
}

struct ActiveStreamObject {
    id: ObjectId,
    uncompressed_size: u64,
    next_chunk_index: u32,
    bytes: Vec<u8>,
}

fn collect_tree_children(
    tree: &Tree,
    seen_trees: &BTreeSet<TreeId>,
    pending_trees: &mut VecDeque<TreeId>,
    all_blobs: &mut BTreeSet<BlobId>,
) -> Result<(), DispatcherError> {
    for entry in tree.entries() {
        match entry.kind {
            EntryKind::Tree { id } => {
                if !seen_trees.contains(&id) {
                    pending_trees.push_back(id);
                }
            }
            EntryKind::Blob { id, .. } | EntryKind::Symlink { target: id } => {
                if entry.mode == FileMode::Directory {
                    return Err(DvalinError::InvalidTree(format!(
                        "directory entry `{}` has non-tree kind",
                        entry.name
                    ))
                    .into());
                }
                all_blobs.insert(id);
            }
        }
    }
    Ok(())
}

async fn decode_frames_into_cas(
    frames: &[CasStreamFrame],
    expected_ids: &[ObjectId],
    cas: &dyn CasStore,
) -> Result<usize, DispatcherError> {
    let mut state = CasFrameDecodeState::default();
    for frame in frames {
        state.step(frame, cas).await?;
    }
    state.finish(frames.is_empty(), expected_ids, cas).await
}

#[derive(Default)]
struct CasFrameDecodeState {
    current: Option<ActiveStreamObject>,
    stored_ids: BTreeSet<ObjectId>,
    saw_done: bool,
}

impl CasFrameDecodeState {
    async fn step(
        &mut self,
        frame: &CasStreamFrame,
        cas: &dyn CasStore,
    ) -> Result<(), DispatcherError> {
        match frame {
            CasStreamFrame::Header {
                id,
                uncompressed_size,
                encoding,
            } => {
                if self.current.is_some() {
                    return Err(DispatcherError::InvalidConfig(
                        "unexpected CAS Header before EndOfObject".to_owned(),
                    ));
                }
                if *encoding != ObjectEncoding::Raw {
                    return Err(DispatcherError::InvalidConfig(format!(
                        "unsupported CAS stream encoding {encoding:?}; expected Raw"
                    )));
                }
                let cap = usize::try_from(*uncompressed_size)
                    .unwrap_or(0)
                    .min(1024 * 1024);
                self.current = Some(ActiveStreamObject {
                    id: *id,
                    uncompressed_size: *uncompressed_size,
                    next_chunk_index: 0,
                    bytes: Vec::with_capacity(cap),
                });
            }
            CasStreamFrame::Chunk {
                id,
                chunk_index,
                data,
            } => {
                let active = self.current.as_mut().ok_or_else(|| {
                    DispatcherError::InvalidConfig(
                        "unexpected CAS Chunk without active Header".to_owned(),
                    )
                })?;
                if active.id != *id {
                    return Err(DispatcherError::InvalidConfig(format!(
                        "CAS Chunk object mismatch: expected {}, got {id}",
                        active.id
                    )));
                }
                if *chunk_index != active.next_chunk_index {
                    return Err(DispatcherError::InvalidConfig(format!(
                        "CAS Chunk out of order for {id}: expected {}, got {chunk_index}",
                        active.next_chunk_index
                    )));
                }
                active.next_chunk_index =
                    active.next_chunk_index.checked_add(1).ok_or_else(|| {
                        DispatcherError::InvalidConfig("CAS chunk index overflow".to_owned())
                    })?;
                active.bytes.extend_from_slice(data);
            }
            CasStreamFrame::EndOfObject { id } => {
                let active = self.current.take().ok_or_else(|| {
                    DispatcherError::InvalidConfig(
                        "unexpected CAS EndOfObject without active Header".to_owned(),
                    )
                })?;
                persist_decoded_cas_object(active, *id, cas).await?;
                self.stored_ids.insert(*id);
            }
            CasStreamFrame::Done { object_count } => {
                if self.current.is_some() {
                    return Err(DispatcherError::InvalidConfig(
                        "CAS Done frame arrived before EndOfObject".to_owned(),
                    ));
                }
                let decoded_count = u64::try_from(self.stored_ids.len()).unwrap_or(u64::MAX);
                if *object_count != decoded_count {
                    return Err(DispatcherError::InvalidConfig(format!(
                        "CAS Done object_count mismatch: stream declared {object_count}, decoded {decoded_count}"
                    )));
                }
                self.saw_done = true;
            }
        }
        Ok(())
    }

    async fn finish(
        self,
        empty: bool,
        expected_ids: &[ObjectId],
        cas: &dyn CasStore,
    ) -> Result<usize, DispatcherError> {
        if self.current.is_some() {
            return Err(DispatcherError::InvalidConfig(
                "CAS stream ended without EndOfObject".to_owned(),
            ));
        }
        if !empty && !self.saw_done {
            return Err(DispatcherError::InvalidConfig(
                "CAS stream ended without Done frame".to_owned(),
            ));
        }

        for expected in expected_ids {
            if !self.stored_ids.contains(expected) && !cas.has_object(expected).await? {
                return Err(DvalinError::NotFound {
                    entity: "cas_object".to_owned(),
                    key: expected.to_hex(),
                }
                .into());
            }
        }

        Ok(self.stored_ids.len())
    }
}

async fn persist_decoded_cas_object(
    active: ActiveStreamObject,
    end_id: ObjectId,
    cas: &dyn CasStore,
) -> Result<(), DispatcherError> {
    if active.id != end_id {
        return Err(DispatcherError::InvalidConfig(format!(
            "CAS EndOfObject mismatch: expected {}, got {end_id}",
            active.id
        )));
    }
    let actual_len = u64::try_from(active.bytes.len())
        .map_err(|_| DispatcherError::InvalidConfig("CAS object exceeds u64::MAX".to_owned()))?;
    if actual_len != active.uncompressed_size {
        return Err(DispatcherError::InvalidConfig(format!(
            "CAS length mismatch for {}: declared {}, received {actual_len}",
            active.id, active.uncompressed_size
        )));
    }
    match active.id {
        ObjectId::Blob(expected_blob) => {
            let stored = cas.put_blob(&active.bytes).await?;
            if stored != expected_blob {
                return Err(DvalinError::HashMismatch {
                    expected: expected_blob.to_hex(),
                    actual: stored.to_hex(),
                }
                .into());
            }
        }
        ObjectId::Tree(expected_tree) => {
            let actual_tree = TreeId::hash_canonical(&active.bytes);
            if actual_tree != expected_tree {
                return Err(DvalinError::HashMismatch {
                    expected: expected_tree.to_hex(),
                    actual: actual_tree.to_hex(),
                }
                .into());
            }
            let tree = Tree::from_canonical_bytes(&active.bytes)?;
            let _ = cas.put_tree(&tree).await?;
        }
    }
    Ok(())
}

/// Directory-backed local Forge job queue (`pending/`, `in-progress/`, `completed/`) for
/// standalone/air-gapped `--queue-dir` execution.
#[derive(Clone, Debug)]
pub struct LocalFileQueue {
    root: PathBuf,
    pending_dir: PathBuf,
    in_progress_dir: PathBuf,
    completed_dir: PathBuf,
}

impl LocalFileQueue {
    /// Initializes `pending/`, `in-progress/`, and `completed/` subdirectories under `root`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError::Io`] if directories cannot be created.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, DispatcherError> {
        let root = root.into();
        let pending_dir = root.join("pending");
        let in_progress_dir = root.join("in-progress");
        let completed_dir = root.join("completed");
        fs::create_dir_all(&pending_dir)?;
        fs::create_dir_all(&in_progress_dir)?;
        fs::create_dir_all(&completed_dir)?;
        Ok(Self {
            root,
            pending_dir,
            in_progress_dir,
            completed_dir,
        })
    }

    /// Returns the queue root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Atomically enqueues a [`ClaimedForgeJob`] into `pending/`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError::Io`] or [`DispatcherError::Json`] if writing or renaming fails.
    pub fn enqueue(&self, job: &ClaimedForgeJob) -> Result<PathBuf, DispatcherError> {
        let file_name = format!("{}.json", sanitize_filename(&job.job_id));
        let final_path = self.pending_dir.join(&file_name);
        let tmp_path = self
            .pending_dir
            .join(format!(".tmp-{file_name}.{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(job)?;
        fs::write(&tmp_path, bytes)?;
        fs::rename(&tmp_path, &final_path)?;
        Ok(final_path)
    }

    fn claim_next(&self, worker_id: &str) -> Result<Option<ClaimedFileJob>, DispatcherError> {
        let mut candidates = Vec::new();
        for entry in fs::read_dir(&self.pending_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(OsStr::to_str) == Some("json")
                && !entry.file_name().to_string_lossy().starts_with('.')
            {
                candidates.push(path);
            }
        }
        candidates.sort();

        for pending_path in candidates {
            let Some(file_name) = pending_path.file_name() else {
                continue;
            };
            let claimed_name = format!(
                "{}.{}",
                sanitize_filename(worker_id),
                file_name.to_string_lossy()
            );
            let in_progress_path = self.in_progress_dir.join(claimed_name);
            match fs::rename(&pending_path, &in_progress_path) {
                Ok(()) => {
                    let raw = fs::read(&in_progress_path)?;
                    let job = parse_queued_job_bytes(&raw, &pending_path)?;
                    return Ok(Some(ClaimedFileJob {
                        job,
                        in_progress_path,
                    }));
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(None)
    }

    fn complete(
        &self,
        claimed: &ClaimedFileJob,
        req: &ForgeJobCompleteRequest,
    ) -> Result<(), DispatcherError> {
        let file_name = format!("{}.json", sanitize_filename(&claimed.job.job_id));
        let final_path = self.completed_dir.join(&file_name);
        let tmp_path = self
            .completed_dir
            .join(format!(".tmp-{file_name}.{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(req)?;
        fs::write(&tmp_path, bytes)?;
        fs::rename(&tmp_path, &final_path)?;
        if let Err(err) = fs::remove_file(&claimed.in_progress_path)
            && err.kind() != ErrorKind::NotFound
        {
            return Err(err.into());
        }
        Ok(())
    }
}

struct ClaimedFileJob {
    job: ClaimedForgeJob,
    in_progress_path: PathBuf,
}

fn parse_queued_job_bytes(
    raw: &[u8],
    source_path: &Path,
) -> Result<ClaimedForgeJob, DispatcherError> {
    if let Ok(claimed) = serde_json::from_slice::<ClaimedForgeJob>(raw) {
        return Ok(claimed);
    }
    let spec: ForgeJobSpec = serde_json::from_slice(raw).map_err(|err| {
        DispatcherError::InvalidConfig(format!(
            "queued job `{}` must be ClaimedForgeJob or ForgeJobSpec JSON: {err}",
            source_path.display()
        ))
    })?;
    let stem = source_path
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or("file-job");
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    Ok(ClaimedForgeJob {
        job_id: stem.to_owned(),
        lease_id: format!("local-{stem}"),
        lease_expires_at_ms: now_ms.saturating_add(3_600_000),
        spec,
    })
}

fn sanitize_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "job".to_owned()
    } else {
        cleaned
    }
}

/// Runtime configuration for [`WorkerDispatcher`].
#[derive(Clone, Debug)]
pub struct WorkerDispatcherConfig {
    /// Worker identifier included in coordinator claim, heartbeat, and completion RPCs.
    pub worker_id: String,
    /// Delay between idle poll cycles.
    pub poll_interval: Duration,
    /// Requested lease TTL in seconds.
    pub lease_secs: u64,
    /// Heartbeat interval while executing a leased job.
    pub heartbeat_interval: Duration,
    /// Optional fallback `TargetGraph` loaded from operator `--config` when `dvalin.toml` is
    /// absent in `job.spec.head_tree`.
    pub fallback_graph: Option<Arc<TargetGraph>>,
    /// Optional config path inside trees to check instead of `dvalin.toml`.
    pub config_path: Option<CanonicalPath>,
    /// Default per-target command timeout when `timeout_secs` is omitted in `dvalin.toml`.
    pub default_timeout: Duration,
}

impl WorkerDispatcherConfig {
    /// Creates a [`WorkerDispatcherConfig`] for `worker_id` with production defaults.
    #[must_use]
    pub fn new(worker_id: impl Into<String>) -> Self {
        Self {
            worker_id: worker_id.into(),
            poll_interval: DEFAULT_WORKER_POLL_INTERVAL,
            lease_secs: DEFAULT_JOB_LEASE_SECS,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            fallback_graph: None,
            config_path: None,
            default_timeout: crate::sandbox::DEFAULT_SANDBOX_TIMEOUT,
        }
    }

    /// Sets the idle poll interval.
    #[must_use]
    pub const fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Sets the requested job lease duration in seconds.
    #[must_use]
    pub const fn with_lease_secs(mut self, lease_secs: u64) -> Self {
        self.lease_secs = lease_secs;
        self
    }

    /// Sets the periodic heartbeat interval during job execution.
    #[must_use]
    pub const fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    /// Sets the fallback [`TargetGraph`] used when a tree has no `dvalin.toml`.
    #[must_use]
    pub fn with_fallback_graph(mut self, graph: Option<Arc<TargetGraph>>) -> Self {
        self.fallback_graph = graph;
        self
    }

    /// Sets a custom repository manifest path inside checked-out trees.
    #[must_use]
    pub fn with_config_path(mut self, config_path: Option<CanonicalPath>) -> Self {
        self.config_path = config_path;
        self
    }

    /// Sets the default target execution timeout.
    #[must_use]
    pub const fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }
}

/// Summary produced after [`WorkerDispatcher`] executes a single claimed Forge job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobDispatchReport {
    /// Claimed job identifier.
    pub job_id: String,
    /// Lease token associated with the execution attempt.
    pub lease_id: String,
    /// Final status reported to coordinator or file queue.
    pub status: ForgeJobStatus,
    /// Outcomes for every target selected by [`AffectedPruner`] or explicit `spec.targets`.
    pub outcomes: Vec<ForgeTargetOutcome>,
    /// Number of CAS trees and blobs downloaded during synchronization (`0` in local-only mode).
    pub cas_objects_synced: usize,
    /// Number of newly produced stdio blobs uploaded via `/v1/cas/put-batch`.
    pub stdio_blobs_uploaded: usize,
    /// Optional terminal error summary when execution aborted before completing targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Source of jobs consumed by [`WorkerDispatcher`].
#[derive(Clone, Debug)]
pub enum DispatchSource {
    /// Poll a remote `dvalind` coordinator over HTTP/2 + `rustls`.
    Coordinator(CoordinatorClient),
    /// Poll a local directory-backed file queue (`--queue-dir`).
    FileQueue(LocalFileQueue),
}

/// Orchestrates job claiming, CAS tree synchronization, trust-tier [`ActionCache`] lookup and
/// output archiving, sandboxed [`WarmWorkerPool`] execution, heartbeats, and completion reporting.
#[derive(Clone)]
pub struct WorkerDispatcher {
    config: WorkerDispatcherConfig,
    source: DispatchSource,
    cas: Arc<dyn CasStore>,
    action_cache: ActionCache,
    pool: WarmWorkerPool,
}

impl fmt::Debug for WorkerDispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerDispatcher")
            .field("config", &self.config)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl WorkerDispatcher {
    /// Constructs a [`WorkerDispatcher`] wired to `source`, `cas`, `action_cache`, and `pool`.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError::InvalidConfig`] if `config.worker_id` is empty or lease/poll
    /// timings are zero.
    pub fn new(
        config: WorkerDispatcherConfig,
        source: DispatchSource,
        cas: Arc<dyn CasStore>,
        action_cache: ActionCache,
        pool: WarmWorkerPool,
    ) -> Result<Self, DispatcherError> {
        if config.worker_id.trim().is_empty() {
            return Err(DispatcherError::InvalidConfig(
                "worker_id must not be empty".to_owned(),
            ));
        }
        if config.lease_secs == 0 {
            return Err(DispatcherError::InvalidConfig(
                "lease_secs must be greater than zero".to_owned(),
            ));
        }
        if config.heartbeat_interval.is_zero() {
            return Err(DispatcherError::InvalidConfig(
                "heartbeat_interval must be greater than zero".to_owned(),
            ));
        }
        Ok(Self {
            config,
            source,
            cas,
            action_cache,
            pool,
        })
    }

    /// Runs a single claim-and-dispatch cycle, processing at most `max_jobs` claimed jobs.
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] if claiming from the coordinator or file queue fails. Individual
    /// job execution failures are reported back to the coordinator/queue and surfaced inside the
    /// returned [`JobDispatchReport`] list.
    pub async fn run_once(
        &self,
        max_jobs: usize,
    ) -> Result<Vec<JobDispatchReport>, DispatcherError> {
        let limit = max_jobs.max(1);
        match &self.source {
            DispatchSource::Coordinator(client) => {
                let claimed = client
                    .claim_jobs(&ForgeJobClaimRequest {
                        worker_id: self.config.worker_id.clone(),
                        max_jobs: limit,
                        lease_secs: self.config.lease_secs,
                    })
                    .await?;
                let mut reports = Vec::with_capacity(claimed.jobs.len());
                for job in claimed.jobs {
                    let report = self.execute_coordinator_job(client, &job).await?;
                    reports.push(report);
                }
                Ok(reports)
            }
            DispatchSource::FileQueue(queue) => {
                let mut reports = Vec::new();
                for _ in 0..limit {
                    let Some(claimed) = queue.claim_next(&self.config.worker_id)? else {
                        break;
                    };
                    let report = self.execute_file_queue_job(queue, &claimed).await?;
                    reports.push(report);
                }
                Ok(reports)
            }
        }
    }

    /// Continuously polls and executes jobs until `shutdown_rx` receives `true` (or closes).
    ///
    /// # Errors
    ///
    /// Returns [`DispatcherError`] on fatal unrecoverable dispatch setup errors; transient
    /// coordinator poll errors are logged and retried after `poll_interval`.
    pub async fn run_loop(
        &self,
        max_jobs_per_poll: usize,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), DispatcherError> {
        loop {
            if *shutdown_rx.borrow() {
                return Ok(());
            }

            match self.run_once(max_jobs_per_poll).await {
                Ok(reports) => {
                    if !reports.is_empty() {
                        continue;
                    }
                }
                Err(err) => {
                    tracing::warn!(worker_id = %self.config.worker_id, error = %err, "worker poll cycle failed");
                }
            }

            tokio::select! {
                () = tokio::time::sleep(self.config.poll_interval) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn execute_coordinator_job(
        &self,
        client: &CoordinatorClient,
        job: &ClaimedForgeJob,
    ) -> Result<JobDispatchReport, DispatcherError> {
        let (stop_tx, stop_rx) = oneshot::channel();
        let hb_client = client.clone();
        let hb_worker_id = self.config.worker_id.clone();
        let hb_job_id = job.job_id.clone();
        let hb_lease_id = job.lease_id.clone();
        let hb_interval = self.config.heartbeat_interval.min(
            Duration::from_secs(self.config.lease_secs.max(1) / 2).max(Duration::from_secs(1)),
        );
        let extend_secs = self.config.lease_secs;

        let hb_handle = tokio::spawn(async move {
            run_heartbeat_loop(
                hb_client,
                hb_worker_id,
                hb_job_id,
                hb_lease_id,
                hb_interval,
                extend_secs,
                stop_rx,
            )
            .await;
        });

        let exec_res = self.execute_job_inner(Some(client), job).await;
        let _ = stop_tx.send(());
        let _ = hb_handle.await;

        let report = match exec_res {
            Ok(report) => report,
            Err(err) => JobDispatchReport {
                job_id: job.job_id.clone(),
                lease_id: job.lease_id.clone(),
                status: ForgeJobStatus::Failed,
                outcomes: Vec::new(),
                cas_objects_synced: 0,
                stdio_blobs_uploaded: 0,
                error: Some(err.to_string()),
            },
        };

        client
            .complete_job(
                &job.job_id,
                &ForgeJobCompleteRequest {
                    worker_id: self.config.worker_id.clone(),
                    lease_id: job.lease_id.clone(),
                    status: report.status,
                    outcomes: report.outcomes.clone(),
                    error: report.error.clone(),
                },
            )
            .await?;

        Ok(report)
    }

    async fn execute_file_queue_job(
        &self,
        queue: &LocalFileQueue,
        claimed: &ClaimedFileJob,
    ) -> Result<JobDispatchReport, DispatcherError> {
        let report = match self.execute_job_inner(None, &claimed.job).await {
            Ok(report) => report,
            Err(err) => JobDispatchReport {
                job_id: claimed.job.job_id.clone(),
                lease_id: claimed.job.lease_id.clone(),
                status: ForgeJobStatus::Failed,
                outcomes: Vec::new(),
                cas_objects_synced: 0,
                stdio_blobs_uploaded: 0,
                error: Some(err.to_string()),
            },
        };

        queue.complete(
            claimed,
            &ForgeJobCompleteRequest {
                worker_id: self.config.worker_id.clone(),
                lease_id: claimed.job.lease_id.clone(),
                status: report.status,
                outcomes: report.outcomes.clone(),
                error: report.error.clone(),
            },
        )?;

        Ok(report)
    }

    async fn execute_job_inner(
        &self,
        coordinator: Option<&CoordinatorClient>,
        job: &ClaimedForgeJob,
    ) -> Result<JobDispatchReport, DispatcherError> {
        let cas_objects_synced = self.sync_job_trees(coordinator, &job.spec).await?;

        let mut lookup = CasObjectLookup::new();
        lookup
            .preload_trees(self.cas.as_ref(), job.spec.head_tree)
            .await?;
        if let Some(base_tree) = job.spec.base_tree {
            lookup.preload_trees(self.cas.as_ref(), base_tree).await?;
        }

        let graph = self.resolve_job_graph(&job.spec, &mut lookup).await?;
        lookup
            .preload_lockfiles(self.cas.as_ref(), &graph, job.spec.head_tree)
            .await?;
        if let Some(base_tree) = job.spec.base_tree {
            lookup
                .preload_lockfiles(self.cas.as_ref(), &graph, base_tree)
                .await?;
        }
        let effective_cfg_path = self
            .config
            .config_path
            .as_ref()
            .or_else(|| graph.config_path());
        let selected_targets =
            select_targets_for_job(&graph, &job.spec, &lookup, effective_cfg_path)?;

        let action_keys = compute_tree_action_keys(
            &graph,
            job.spec.head_tree,
            &lookup,
            &self.pool,
            &BTreeMap::new(),
            effective_cfg_path,
        )
        .await?;

        let trust_tier = CacheTrustTier::from(job.spec.trust_tier);
        let mut outcomes = Vec::with_capacity(selected_targets.len());
        let mut stdio_blobs = Vec::new();
        let mut failed_targets = BTreeSet::new();

        for spec in selected_targets {
            let outcome = self
                .run_or_hydrate_target(
                    job,
                    &graph,
                    &spec,
                    &action_keys,
                    trust_tier,
                    &mut failed_targets,
                )
                .await?;
            stdio_blobs.push(outcome.stdout_blob);
            stdio_blobs.push(outcome.stderr_blob);
            outcomes.push(outcome);
        }

        let stdio_blobs_uploaded = match coordinator {
            Some(client) => {
                client
                    .upload_blobs_to_server(&job.spec.repo, &stdio_blobs, self.cas.as_ref())
                    .await?
            }
            None => 0,
        };

        let status = if failed_targets.is_empty() {
            ForgeJobStatus::Passed
        } else {
            ForgeJobStatus::Failed
        };

        Ok(JobDispatchReport {
            job_id: job.job_id.clone(),
            lease_id: job.lease_id.clone(),
            status,
            outcomes,
            cas_objects_synced,
            stdio_blobs_uploaded,
            error: None,
        })
    }

    async fn sync_job_trees(
        &self,
        coordinator: Option<&CoordinatorClient>,
        spec: &ForgeJobSpec,
    ) -> Result<usize, DispatcherError> {
        let Some(client) = coordinator else {
            return Ok(0);
        };
        let mut synced = client
            .sync_tree_into_cas(&spec.repo, spec.head_tree, self.cas.as_ref())
            .await?;
        if let Some(base_tree) = spec.base_tree {
            synced += client
                .sync_tree_into_cas(&spec.repo, base_tree, self.cas.as_ref())
                .await?;
        }
        Ok(synced)
    }

    async fn resolve_job_graph(
        &self,
        spec: &ForgeJobSpec,
        lookup: &mut CasObjectLookup,
    ) -> Result<Arc<TargetGraph>, DispatcherError> {
        if let Some(tree_graph) = load_target_graph_from_tree(
            self.cas.as_ref(),
            lookup,
            spec.head_tree,
            self.config.config_path.as_ref(),
        )
        .await?
        {
            return Ok(Arc::new(tree_graph));
        }
        self.config
            .fallback_graph
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| {
                DispatcherError::InvalidConfig(format!(
                    "no dvalin.toml found in head_tree {} and no fallback --config supplied",
                    spec.head_tree
                ))
            })
    }

    async fn run_or_hydrate_target(
        &self,
        job: &ClaimedForgeJob,
        graph: &TargetGraph,
        spec: &TargetSpec,
        action_keys: &BTreeMap<String, crate::action_cache::ActionKey>,
        trust_tier: CacheTrustTier,
        failed_targets: &mut BTreeSet<String>,
    ) -> Result<ForgeTargetOutcome, DispatcherError> {
        if spec
            .deps
            .iter()
            .any(|dep| failed_targets.contains(dep.as_str()))
        {
            failed_targets.insert(spec.name.clone());
            let err_blob = self
                .cas
                .put_blob(b"skipped due to failed dependency target\n")
                .await?;
            let empty_blob = self.cas.put_blob(b"").await?;
            return Ok(ForgeTargetOutcome {
                target_name: spec.name.clone(),
                exit_code: -1,
                cache_hit: false,
                duration_ms: 0,
                stdout_blob: empty_blob,
                stderr_blob: err_blob,
            });
        }

        let action_key = *action_keys.get(&spec.name).ok_or_else(|| {
            DispatcherError::Manifest(format!("missing computed action key for `{}`", spec.name))
        })?;

        if let Some(cached) = self
            .action_cache
            .get_for_tier(&action_key, trust_tier)
            .await?
            && cached.exit_code == 0
        {
            return Ok(ForgeTargetOutcome {
                target_name: spec.name.clone(),
                exit_code: cached.exit_code,
                cache_hit: true,
                duration_ms: cached.duration_ms,
                stdout_blob: cached.stdout_blob,
                stderr_blob: cached.stderr_blob,
            });
        }

        let timeout = spec
            .timeout_secs
            .map_or(self.config.default_timeout, Duration::from_secs);
        let capture = WorkerOutputCapture {
            cache: self.action_cache.clone(),
            action_key,
            trust_tier,
            declared_outputs: spec.outputs.clone(),
        };
        let env_layers = resolve_target_env_layers(graph, spec)?;
        let worker_job = WorkerJob::new(
            format!("{}-{}", job.job_id, spec.name),
            spec.name.clone(),
            job.spec.repo.clone(),
            job.spec.head_tree,
            spec.command.clone(),
        )
        .with_env_allowlist(spec.env_allowlist.clone())
        .with_env_layers(env_layers)
        .with_trust_tier(trust_tier)
        .with_timeout(timeout)
        .with_output_capture(capture);

        let res = self.pool.execute_job(worker_job).await?;
        if !res.succeeded() {
            failed_targets.insert(spec.name.clone());
        }
        Ok(ForgeTargetOutcome {
            target_name: spec.name.clone(),
            exit_code: res.exit_code.unwrap_or(-1),
            cache_hit: false,
            duration_ms: res.duration_ms,
            stdout_blob: res.stdout_blob,
            stderr_blob: res.stderr_blob,
        })
    }
}

fn select_targets_for_job(
    graph: &TargetGraph,
    spec: &ForgeJobSpec,
    lookup: &CasObjectLookup,
    config_path: Option<&CanonicalPath>,
) -> Result<Vec<TargetSpec>, DispatcherError> {
    if !spec.targets.is_empty() {
        let mut requested = BTreeSet::new();
        for target_name in &spec.targets {
            if !graph.contains(target_name) {
                return Err(DispatcherError::Manifest(format!(
                    "job requested unknown target `{target_name}`"
                )));
            }
            requested.insert(target_name.as_str());
        }
        return Ok(graph
            .topo_order()
            .into_iter()
            .filter(|t| requested.contains(t.name.as_str()))
            .cloned()
            .collect());
    }

    let pruner = make_pruner(graph, config_path);
    let plan = if graph.lockfiles().is_empty() {
        pruner.prune_trees(spec.base_tree.as_ref(), &spec.head_tree, lookup, lookup)
    } else {
        pruner.prune_trees_with_blobs(
            spec.base_tree.as_ref(),
            &spec.head_tree,
            lookup,
            lookup,
            lookup,
            lookup,
        )
    }
    .map_err(|err| DispatcherError::Manifest(err.to_string()))?;
    Ok(plan.affected_targets)
}

async fn run_heartbeat_loop(
    client: CoordinatorClient,
    worker_id: String,
    job_id: String,
    lease_id: String,
    interval: Duration,
    extend_secs: u64,
    mut stop_rx: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            () = tokio::time::sleep(interval) => {
                let req = ForgeJobHeartbeatRequest {
                    worker_id: worker_id.clone(),
                    lease_id: lease_id.clone(),
                    extend_secs,
                };
                if let Err(err) = client.heartbeat_job(&job_id, &req).await {
                    tracing::warn!(job_id = %job_id, error = %err, "worker heartbeat failed");
                }
            }
        }
    }
}

impl From<DispatcherError> for ForgeError {
    fn from(err: DispatcherError) -> Self {
        Self::Dispatcher(Box::new(err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn dangerous_env_detection_and_ceiling_sanitization() {
        for blocked in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "aws_session_token",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "DVALIN_TOKEN",
            "MY_SECRET_KEY",
            "DB_PASSWORD",
            "SSH_PRIVATE_KEY",
            "OPENAI_API_KEY",
        ] {
            assert!(
                is_dangerous_env_key(blocked),
                "expected `{blocked}` to be treated as dangerous"
            );
        }

        for safe in [
            "PATH",
            "HOME",
            "LANG",
            "LC_ALL",
            "RUSTUP_HOME",
            "CARGO_HOME",
        ] {
            assert!(
                !is_dangerous_env_key(safe),
                "expected `{safe}` to remain permitted"
            );
        }

        let input = vec![
            "PATH".to_owned(),
            "AWS_SECRET_ACCESS_KEY".to_owned(),
            "HOME".to_owned(),
            "GITHUB_TOKEN".to_owned(),
            "PATH".to_owned(),
            "BAD=KEY".to_owned(),
            "  CARGO_HOME ".to_owned(),
        ];
        assert_eq!(
            sanitize_env_ceiling(&input),
            vec!["PATH", "HOME", "CARGO_HOME"]
        );
    }

    #[test]
    fn parse_token_material_handles_hex_bearer_and_mint_json() -> TestResult {
        assert_eq!(parse_token_material("deadbeef")?, "deadbeef");
        assert_eq!(
            parse_token_material("Bearer 0123456789abcdef\n")?,
            "0123456789abcdef"
        );

        let mint_json = r#"{"token":{"version":1},"bearer":"cafe0123"}"#;
        assert_eq!(parse_token_material(mint_json)?, "cafe0123");

        assert!(matches!(
            parse_token_material("   "),
            Err(DispatcherError::InvalidConfig(_))
        ));
        assert!(matches!(
            parse_token_material("{}"),
            Err(DispatcherError::InvalidConfig(_) | DispatcherError::Json(_))
        ));
        Ok(())
    }

    #[test]
    fn filter_safe_host_env_strips_secrets() {
        let vars = vec![
            ("PATH", "/usr/bin"),
            ("AWS_SECRET_ACCESS_KEY", "secret"),
            ("GITHUB_TOKEN", "ghp_123"),
            ("DVALIN_TOKEN", "abc"),
            ("RUSTUP_HOME", "/opt/rustup"),
        ];
        let filtered = filter_safe_host_env(vars);
        assert_eq!(
            filtered,
            vec![
                (OsString::from("PATH"), OsString::from("/usr/bin")),
                (OsString::from("RUSTUP_HOME"), OsString::from("/opt/rustup")),
            ]
        );
    }
}
