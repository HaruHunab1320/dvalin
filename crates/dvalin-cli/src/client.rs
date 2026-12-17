//! Typed `HTTP/2` + `rustls` client for the `dvalind` `v1` API.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use dvalin_cas::{DEFAULT_CHUNK_SIZE, LocalNvmeCas};
use dvalin_core::{
    BlobId, CasStore, ChangesetId, DvalinError, ObjectId, RefRecord, RepoId, StoredChangeset, Tree,
    TreeId,
};
use dvalin_proto::v1::{
    AffectedPathsRequest, AffectedPathsResponse, ApiError, BlamePathRequest, BlamePathResponse,
    CasStreamFrame, CommitRequest, CommitResponse, DiffChangesetsRequest, DiffChangesetsResponse,
    GetBatchRequest, HasManyRequest, HasManyResponse, LandRequest, LandResponse, ListTreeRequest,
    ListTreeResponse, LogHistoryRequest, LogHistoryResponse, MergeRequest, MergeResponse,
    ObjectEncoding, PutBatchResponse, ReadFileRequest, ReadFileResponse, RebaseRequest,
};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Serialize, de::DeserializeOwned};

use crate::error::{CliError, Result, http_status_to_api_error_code};

const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(60);

/// Default payload byte budget (`16 MiB`) per `POST /v1/cas/put-batch` request chunk.
pub const MAX_PUT_BATCH_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `CasStreamFrame` entries permitted in a single `POST /v1/cas/put-batch` request chunk.
pub const MAX_PUT_BATCH_FRAMES: usize = 1024;
/// Conservative JSON body ceiling (`48 MiB`) to avoid exceeding the server's `64 MiB` request cap.
const MAX_PUT_BATCH_JSON_BYTES: usize = 48 * 1024 * 1024;

/// Configuration options for constructing a [`DvalinClient`].
#[derive(Clone, PartialEq, Eq)]
pub struct DvalinClientConfig {
    /// Base URL of the `dvalind` server (e.g., `https://127.0.0.1:8443`).
    pub base_url: String,
    /// Optional bearer token string (hex-encoded `SignedCapabilityToken` `JSON` or raw token).
    pub token: Option<String>,
    /// Optional custom TLS CA certificate `PEM` file path.
    pub ca_cert_path: Option<PathBuf>,
    /// Request timeout duration.
    pub timeout: Duration,
}

impl fmt::Debug for DvalinClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DvalinClientConfig")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert_path", &self.ca_cert_path)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl DvalinClientConfig {
    /// Creates a [`DvalinClientConfig`] targeting `base_url` with sensible defaults.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            token: None,
            ca_cert_path: None,
            timeout: DEFAULT_HTTP_TIMEOUT,
        }
    }

    /// Attaches a bearer token string.
    #[must_use]
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    /// Attaches an optional custom CA `PEM` path.
    #[must_use]
    pub fn with_ca_cert_path(mut self, ca_cert_path: Option<PathBuf>) -> Self {
        self.ca_cert_path = ca_cert_path;
        self
    }
}

/// Asynchronous `v1` protocol client wrapping [`reqwest::Client`] with pure-Rust `rustls`.
#[derive(Clone)]
pub struct DvalinClient {
    http: reqwest::Client,
    base_url: String,
    token: Option<String>,
}

impl fmt::Debug for DvalinClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DvalinClient")
            .field("http", &self.http)
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl DvalinClient {
    /// Builds a new [`DvalinClient`] from `config`, loading optional custom `PEM` CA certificates.
    ///
    /// Automatically bypasses system/environment HTTP proxies (`.no_proxy()`) when `base_url`
    /// targets a loopback host (`localhost`, `127.0.0.1`, `::1`, `[::1]`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError::InvalidInput`] if `base_url` is malformed, [`CliError::NotFound`] if
    /// `ca_cert_path` does not exist, [`CliError::Crypto`] if the `PEM` certificate is invalid, or
    /// [`CliError::Http`] if TLS/client construction fails.
    pub fn new(config: DvalinClientConfig) -> Result<Self> {
        let base_url = config.base_url.trim().trim_end_matches('/').to_owned();
        let is_loopback = is_loopback_base_url(&base_url)?;

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(config.timeout);
        if is_loopback {
            builder = builder.no_proxy();
        }

        if let Some(ca_path) = &config.ca_cert_path {
            let pem_bytes = match fs::read(ca_path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(CliError::NotFound(format!(
                        "CA certificate not found at `{}`",
                        ca_path.display()
                    )));
                }
                Err(err) => return Err(CliError::io_path(ca_path, err)),
            };
            let cert = reqwest::Certificate::from_pem(&pem_bytes).map_err(|err| {
                CliError::Crypto(format!(
                    "invalid PEM CA certificate at `{}`: {err}",
                    ca_path.display()
                ))
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let http = builder.build()?;
        let token = config
            .token
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty());

        Ok(Self {
            http,
            base_url,
            token,
        })
    }

    /// Returns the normalized server base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns a cloned client using `token` for `Authorization: Bearer` headers.
    #[must_use]
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty());
        self
    }

    /// Checks server readiness via `GET /v1/health`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Api`] or [`CliError::Http`] if the server is unhealthy or unreachable.
    pub async fn health(&self) -> Result<()> {
        let _ = self.send_empty_get("/v1/health").await?;
        Ok(())
    }

    /// Negotiates which candidate CAS digests exist on the server (`POST /v1/cas/has-many`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn has_many(&self, req: &HasManyRequest) -> Result<HasManyResponse> {
        self.post_json("/v1/cas/has-many", req).await
    }

    /// Uploads chunked CAS object frames (`POST /v1/cas/put-batch`), splitting complete object
    /// streams into bounded sub-batches respecting [`MAX_PUT_BATCH_FRAMES`] and
    /// [`MAX_PUT_BATCH_BYTES`] while keeping individual objects exceeding [`MAX_PUT_BATCH_BYTES`]
    /// in their own request up to the server limit.
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn put_batch(&self, frames: &[CasStreamFrame]) -> Result<PutBatchResponse> {
        let Some(groups) = split_complete_object_groups(frames) else {
            return self.post_json("/v1/cas/put-batch", frames).await;
        };
        if groups.is_empty() {
            return self.post_json("/v1/cas/put-batch", frames).await;
        }

        let mut combined = PutBatchResponse {
            stored: Vec::new(),
            deduplicated: Vec::new(),
            bytes_received: 0,
        };
        let mut batch: Vec<CasStreamFrame> = Vec::new();
        let mut batch_objects: u64 = 0;
        let mut batch_payload_bytes: usize = 0;
        let mut batch_json_bytes: usize = 2;

        for group in groups {
            let exceeds_frames = batch
                .len()
                .saturating_add(group.frames.len())
                .saturating_add(1)
                > MAX_PUT_BATCH_FRAMES;
            let exceeds_payload =
                batch_payload_bytes.saturating_add(group.payload_bytes) > MAX_PUT_BATCH_BYTES;
            let exceeds_json = batch_json_bytes
                .saturating_add(group.json_bytes)
                .saturating_add(64)
                > MAX_PUT_BATCH_JSON_BYTES;

            if !batch.is_empty() && (exceeds_frames || exceeds_payload || exceeds_json) {
                batch.push(CasStreamFrame::Done {
                    object_count: batch_objects,
                });
                let resp: PutBatchResponse = self.post_json("/v1/cas/put-batch", &batch).await?;
                merge_put_batch_response(&mut combined, resp);
                batch.clear();
                batch_objects = 0;
                batch_payload_bytes = 0;
                batch_json_bytes = 2;
            }

            batch.extend_from_slice(group.frames);
            batch_objects = batch_objects.saturating_add(1);
            batch_payload_bytes = batch_payload_bytes.saturating_add(group.payload_bytes);
            batch_json_bytes = batch_json_bytes.saturating_add(group.json_bytes);
        }

        if !batch.is_empty() {
            batch.push(CasStreamFrame::Done {
                object_count: batch_objects,
            });
            let resp: PutBatchResponse = self.post_json("/v1/cas/put-batch", &batch).await?;
            merge_put_batch_response(&mut combined, resp);
        }

        Ok(combined)
    }

    /// Downloads chunked CAS object frames (`POST /v1/cas/get-batch`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn get_batch(&self, req: &GetBatchRequest) -> Result<Vec<CasStreamFrame>> {
        self.post_json("/v1/cas/get-batch", req).await
    }

    /// Lists all references in `repo` (`GET /v1/refs/{repo}`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn list_refs(&self, repo: &RepoId) -> Result<Vec<RefRecord>> {
        self.get_json(&format!("/v1/refs/{repo}")).await
    }

    /// Fetches a persisted changeset (`GET /v1/changesets/{repo}/{changeset_id}`) and verifies
    /// its canonical `ChangesetId` digest and repository identity.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Core`] (`HashMismatch`) if the server's changeset digest or ID does
    /// not match, [`CliError::InvalidInput`] if the repository mismatches, or translates HTTP
    /// `ApiError` responses / transport / JSON failures into [`CliError`].
    pub async fn get_changeset(
        &self,
        repo: &RepoId,
        changeset_id: &ChangesetId,
    ) -> Result<StoredChangeset> {
        let stored: StoredChangeset = self
            .get_json(&format!("/v1/changesets/{repo}/{changeset_id}"))
            .await?;
        if &stored.changeset.id != changeset_id {
            return Err(CliError::Core(DvalinError::HashMismatch {
                expected: changeset_id.to_hex(),
                actual: stored.changeset.id.to_hex(),
            }));
        }
        if &stored.changeset.repo != repo {
            return Err(CliError::InvalidInput(format!(
                "changeset `{changeset_id}` belongs to repository `{}`, expected `{repo}`",
                stored.changeset.repo
            )));
        }
        stored.changeset.verify_id()?;
        Ok(stored)
    }

    /// Submits a new changeset commit (`POST /v1/vcs/commit`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn commit(&self, req: &CommitRequest) -> Result<CommitResponse> {
        self.post_json("/v1/vcs/commit", req).await
    }

    /// Performs a server-side 3-way merge (`POST /v1/vcs/merge`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn merge(&self, req: &MergeRequest) -> Result<MergeResponse> {
        self.post_json("/v1/vcs/merge", req).await
    }

    /// Performs a server-side rebase (`POST /v1/vcs/rebase`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn rebase(&self, req: &RebaseRequest) -> Result<MergeResponse> {
        self.post_json("/v1/vcs/rebase", req).await
    }

    /// Optimistically lands a changeset onto a target ref (`POST /v1/vcs/land`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn land(&self, req: &LandRequest) -> Result<LandResponse> {
        self.post_json("/v1/vcs/land", req).await
    }

    /// Reads a file at a changeset without a local checkout (`POST /v1/query/read`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn read_file(&self, req: &ReadFileRequest) -> Result<ReadFileResponse> {
        self.post_json("/v1/query/read", req).await
    }

    /// Lists a directory tree at a changeset without a local checkout (`POST /v1/query/tree`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn list_tree(&self, req: &ListTreeRequest) -> Result<ListTreeResponse> {
        self.post_json("/v1/query/tree", req).await
    }

    /// Diffs two changesets server-side (`POST /v1/query/diff`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn diff_changesets(
        &self,
        req: &DiffChangesetsRequest,
    ) -> Result<DiffChangesetsResponse> {
        self.post_json("/v1/query/diff", req).await
    }

    /// Walks changeset history starting from `head` (`POST /v1/query/history`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn log_history(&self, req: &LogHistoryRequest) -> Result<LogHistoryResponse> {
        self.post_json("/v1/query/history", req).await
    }

    /// Queries path-level blame attribution (`POST /v1/query/blame`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn blame_path(&self, req: &BlamePathRequest) -> Result<BlamePathResponse> {
        self.post_json("/v1/query/blame", req).await
    }

    /// Queries affected paths and changed directory Merkle hashes (`POST /v1/query/affected`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn affected_paths(
        &self,
        req: &AffectedPathsRequest,
    ) -> Result<AffectedPathsResponse> {
        self.post_json("/v1/query/affected", req).await
    }

    fn url(&self, route: &str) -> String {
        format!("{}{route}", self.base_url)
    }

    fn auth_headers(&self, include_json_content_type: bool) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        if include_json_content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        if let Some(token) = &self.token {
            let value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|err| {
                CliError::InvalidInput(format!("bearer token contains invalid header bytes: {err}"))
            })?;
            headers.insert(AUTHORIZATION, value);
        }
        Ok(headers)
    }

    async fn send_empty_get(&self, route: &str) -> Result<Vec<u8>> {
        let headers = self.auth_headers(false)?;
        let resp = self
            .http
            .get(self.url(route))
            .headers(headers)
            .send()
            .await?;
        extract_ok_bytes(resp).await
    }

    async fn get_json<Res: DeserializeOwned>(&self, route: &str) -> Result<Res> {
        let bytes = self.send_empty_get(route).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn post_json<Req: Serialize + ?Sized, Res: DeserializeOwned>(
        &self,
        route: &str,
        body: &Req,
    ) -> Result<Res> {
        let payload = serde_json::to_vec(body)?;
        let headers = self.auth_headers(true)?;
        let resp = self
            .http
            .post(self.url(route))
            .headers(headers)
            .body(payload)
            .send()
            .await?;
        let bytes = extract_ok_bytes(resp).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

fn is_loopback_base_url(base_url: &str) -> Result<bool> {
    if base_url.is_empty()
        || (!base_url.starts_with("http://") && !base_url.starts_with("https://"))
    {
        return Err(CliError::InvalidInput(format!(
            "invalid server URL `{base_url}` (expected http:// or https://)"
        )));
    }
    let parsed = reqwest::Url::parse(base_url).map_err(|err| {
        CliError::InvalidInput(format!(
            "invalid server URL `{base_url}` (expected http:// or https://): {err}"
        ))
    })?;
    let Some(host) = parsed.host_str() else {
        return Err(CliError::InvalidInput(format!(
            "invalid server URL `{base_url}` (missing host)"
        )));
    };
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.eq_ignore_ascii_case("localhost")
        || unbracketed == "127.0.0.1"
        || unbracketed == "::1"
    {
        return Ok(true);
    }
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(ip.is_loopback());
    }
    Ok(false)
}

struct ObjectFrameGroup<'a> {
    frames: &'a [CasStreamFrame],
    payload_bytes: usize,
    json_bytes: usize,
}

fn split_complete_object_groups(frames: &[CasStreamFrame]) -> Option<Vec<ObjectFrameGroup<'_>>> {
    if frames.is_empty() {
        return Some(Vec::new());
    }

    let mut groups = Vec::new();
    let mut start: Option<usize> = None;
    let mut current_id: Option<ObjectId> = None;
    let mut payload_bytes: usize = 0;
    let mut json_bytes: usize = 0;
    let mut saw_done = false;

    for (idx, frame) in frames.iter().enumerate() {
        if saw_done {
            return None;
        }
        match frame {
            CasStreamFrame::Header { id, .. } => {
                if start.is_some() {
                    return None;
                }
                start = Some(idx);
                current_id = Some(*id);
                payload_bytes = 0;
                json_bytes = estimate_frame_json_bytes(frame);
            }
            CasStreamFrame::Chunk { id, data, .. } => {
                if current_id != Some(*id) {
                    return None;
                }
                payload_bytes = payload_bytes.saturating_add(data.len());
                json_bytes = json_bytes.saturating_add(estimate_frame_json_bytes(frame));
            }
            CasStreamFrame::EndOfObject { id } => {
                let group_start = start.take()?;
                if current_id.take() != Some(*id) {
                    return None;
                }
                json_bytes = json_bytes.saturating_add(estimate_frame_json_bytes(frame));
                groups.push(ObjectFrameGroup {
                    frames: &frames[group_start..=idx],
                    payload_bytes,
                    json_bytes,
                });
            }
            CasStreamFrame::Done { object_count } => {
                if start.is_some() || u64::try_from(groups.len()).ok() != Some(*object_count) {
                    return None;
                }
                saw_done = true;
            }
        }
    }

    if start.is_some() || !saw_done {
        return None;
    }
    Some(groups)
}

fn estimate_frame_json_bytes(frame: &CasStreamFrame) -> usize {
    match frame {
        CasStreamFrame::Chunk { data, .. } => {
            let encoded_data: usize = data
                .iter()
                .map(|&b| {
                    if b >= 100 {
                        4
                    } else if b >= 10 {
                        3
                    } else {
                        2
                    }
                })
                .sum();
            encoded_data.saturating_add(192)
        }
        CasStreamFrame::Header { .. }
        | CasStreamFrame::EndOfObject { .. }
        | CasStreamFrame::Done { .. } => 200,
    }
}

fn merge_put_batch_response(target: &mut PutBatchResponse, next: PutBatchResponse) {
    target.stored.extend(next.stored);
    target.deduplicated.extend(next.deduplicated);
    target.bytes_received = target.bytes_received.saturating_add(next.bytes_received);
}

async fn extract_ok_bytes(resp: reqwest::Response) -> Result<Vec<u8>> {
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if status.is_success() {
        return Ok(bytes.to_vec());
    }

    let status_u16 = status.as_u16();
    if let Ok(api_err) = serde_json::from_slice::<ApiError>(&bytes) {
        return Err(CliError::Api {
            status: status_u16,
            error: api_err,
        });
    }

    let fallback_msg = String::from_utf8_lossy(&bytes).trim().to_owned();
    let message = if fallback_msg.is_empty() {
        format!("HTTP {status}")
    } else {
        fallback_msg
    };
    Err(CliError::Api {
        status: status_u16,
        error: ApiError {
            code: http_status_to_api_error_code(status_u16),
            message,
            detail: None,
            retryable: false,
        },
    })
}

struct ActiveStreamObject {
    id: ObjectId,
    uncompressed_size: u64,
    encoding: ObjectEncoding,
    next_chunk_index: u32,
    bytes: Vec<u8>,
}

/// Decodes `CasStreamFrame` batches returned by `POST /v1/cas/get-batch`, verifies `BLAKE3`
/// integrity, and persists each object into `cas`.
///
/// # Errors
///
/// Returns [`CliError::InvalidInput`] on malformed frame ordering, [`CliError::Core`] on digest
/// mismatch, or [`CliError::Cas`] on local CAS failure.
pub async fn decode_frames_into_cas(
    frames: &[CasStreamFrame],
    expected_ids: &[ObjectId],
    cas: &LocalNvmeCas,
) -> Result<usize> {
    let mut state = StreamDecodeState::default();
    for frame in frames {
        state.step(frame, cas).await?;
    }
    state.finish(frames.is_empty(), expected_ids, cas).await
}

#[derive(Default)]
struct StreamDecodeState {
    current: Option<ActiveStreamObject>,
    stored_ids: BTreeSet<ObjectId>,
    saw_done: bool,
}

impl StreamDecodeState {
    async fn step(&mut self, frame: &CasStreamFrame, cas: &LocalNvmeCas) -> Result<()> {
        if self.saw_done {
            return Err(CliError::InvalidInput(
                "unexpected CAS stream frame after Done".to_owned(),
            ));
        }
        match frame {
            CasStreamFrame::Header {
                id,
                uncompressed_size,
                encoding,
            } => {
                if self.current.is_some() {
                    return Err(CliError::InvalidInput(
                        "unexpected CAS Header before EndOfObject".to_owned(),
                    ));
                }
                self.current = Some(ActiveStreamObject {
                    id: *id,
                    uncompressed_size: *uncompressed_size,
                    encoding: *encoding,
                    next_chunk_index: 0,
                    bytes: Vec::new(),
                });
            }
            CasStreamFrame::Chunk {
                id,
                chunk_index,
                data,
            } => {
                let active = self.current.as_mut().ok_or_else(|| {
                    CliError::InvalidInput("unexpected CAS Chunk without active Header".to_owned())
                })?;
                if active.id != *id {
                    return Err(CliError::InvalidInput(format!(
                        "CAS Chunk object mismatch: expected {}, got {id}",
                        active.id
                    )));
                }
                if *chunk_index != active.next_chunk_index {
                    return Err(CliError::InvalidInput(format!(
                        "CAS Chunk out of order for {id}: expected {}, got {chunk_index}",
                        active.next_chunk_index
                    )));
                }
                active.next_chunk_index = active
                    .next_chunk_index
                    .checked_add(1)
                    .ok_or_else(|| CliError::InvalidInput("CAS chunk index overflow".to_owned()))?;
                active.bytes.extend_from_slice(data);
            }
            CasStreamFrame::EndOfObject { id } => {
                let active = self.current.take().ok_or_else(|| {
                    CliError::InvalidInput("unexpected EndOfObject without Header".to_owned())
                })?;
                if active.id != *id {
                    return Err(CliError::InvalidInput(format!(
                        "CAS EndOfObject mismatch: expected {}, got {id}",
                        active.id
                    )));
                }
                persist_decoded_object(active, cas).await?;
                self.stored_ids.insert(*id);
            }
            CasStreamFrame::Done { object_count } => {
                if self.current.is_some() {
                    return Err(CliError::InvalidInput(
                        "CAS Done frame arrived before EndOfObject".to_owned(),
                    ));
                }
                let expected_count = u64::try_from(self.stored_ids.len()).unwrap_or(u64::MAX);
                if *object_count != expected_count {
                    return Err(CliError::InvalidInput(format!(
                        "CAS Done object_count mismatch: stream declared {object_count}, decoded {expected_count}"
                    )));
                }
                self.saw_done = true;
            }
        }
        Ok(())
    }

    async fn finish(
        self,
        stream_was_empty: bool,
        expected_ids: &[ObjectId],
        cas: &LocalNvmeCas,
    ) -> Result<usize> {
        if self.current.is_some() {
            return Err(CliError::InvalidInput(
                "CAS stream ended without EndOfObject".to_owned(),
            ));
        }
        if !stream_was_empty && !self.saw_done {
            return Err(CliError::InvalidInput(
                "CAS stream ended without Done frame".to_owned(),
            ));
        }

        for expected in expected_ids {
            if !self.stored_ids.contains(expected) && !cas.has_object(expected).await? {
                return Err(CliError::Core(DvalinError::NotFound {
                    entity: "cas_object".to_owned(),
                    key: expected.to_hex(),
                }));
            }
        }

        Ok(self.stored_ids.len())
    }
}

async fn persist_decoded_object(active: ActiveStreamObject, cas: &LocalNvmeCas) -> Result<()> {
    match active.encoding {
        ObjectEncoding::Zstd => {
            cas.put_compressed_object(&active.id, &active.bytes).await?;
        }
        ObjectEncoding::Raw => {
            let actual_len = u64::try_from(active.bytes.len())
                .map_err(|_| CliError::InvalidInput("CAS raw object exceeds u64".to_owned()))?;
            if actual_len != active.uncompressed_size {
                return Err(CliError::InvalidInput(format!(
                    "CAS raw length mismatch for {}: header declared {}, received {actual_len}",
                    active.id, active.uncompressed_size
                )));
            }
            match active.id {
                ObjectId::Blob(expected_blob) => {
                    let actual_id = BlobId::hash_bytes(&active.bytes);
                    if actual_id != expected_blob {
                        return Err(CliError::Core(DvalinError::HashMismatch {
                            expected: expected_blob.to_hex(),
                            actual: actual_id.to_hex(),
                        }));
                    }
                    let _ = cas.put_blob(&active.bytes).await?;
                }
                ObjectId::Tree(expected_tree) => {
                    let actual_id = TreeId::hash_canonical(&active.bytes);
                    if actual_id != expected_tree {
                        return Err(CliError::Core(DvalinError::HashMismatch {
                            expected: expected_tree.to_hex(),
                            actual: actual_id.to_hex(),
                        }));
                    }
                    let tree = Tree::from_canonical_bytes(&active.bytes)?;
                    let _ = cas.put_tree(&tree).await?;
                }
            }
        }
    }
    Ok(())
}

/// Encodes objects present in `cas` as bounded-chunk `CasStreamFrame`s for `POST /v1/cas/put-batch`.
///
/// `uncompressed_sizes` may supply known uncompressed byte lengths; if absent for an object when
/// using `ObjectEncoding::Zstd`, the object is read uncompressed to compute its exact header size.
///
/// # Errors
///
/// Returns [`CliError::Cas`] / [`CliError::Core`] if an object cannot be read from `cas`, or
/// [`CliError::InvalidInput`] if chunk counts exceed `u32::MAX`.
pub async fn encode_objects_as_frames(
    cas: &LocalNvmeCas,
    ids: &[ObjectId],
    uncompressed_sizes: &BTreeMap<ObjectId, u64>,
    preferred_encoding: ObjectEncoding,
) -> Result<Vec<CasStreamFrame>> {
    let mut frames = Vec::new();
    let mut count = 0u64;

    for &id in ids {
        let (uncompressed_size, payload, encoding) = match preferred_encoding {
            ObjectEncoding::Zstd => {
                if let Some(&known_size) = uncompressed_sizes.get(&id) {
                    let compressed = cas.get_compressed_object(&id).await?;
                    (known_size, compressed, ObjectEncoding::Zstd)
                } else {
                    let raw = read_raw_object(cas, id).await?;
                    let size = u64::try_from(raw.len()).unwrap_or(u64::MAX);
                    (size, raw, ObjectEncoding::Raw)
                }
            }
            ObjectEncoding::Raw => {
                let raw = read_raw_object(cas, id).await?;
                let size = u64::try_from(raw.len()).unwrap_or(u64::MAX);
                (size, raw, ObjectEncoding::Raw)
            }
        };

        frames.push(CasStreamFrame::Header {
            id,
            uncompressed_size,
            encoding,
        });

        for (idx, chunk) in payload.chunks(DEFAULT_CHUNK_SIZE).enumerate() {
            let chunk_index = u32::try_from(idx).map_err(|_| {
                CliError::InvalidInput("CAS chunk index exceeds u32::MAX".to_owned())
            })?;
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
    Ok(frames)
}

async fn read_raw_object(cas: &LocalNvmeCas, id: ObjectId) -> Result<Vec<u8>> {
    match id {
        ObjectId::Blob(blob_id) => Ok(cas.get_blob(&blob_id).await?),
        ObjectId::Tree(tree_id) => {
            let tree = cas.get_tree(&tree_id).await?;
            Ok(tree.canonical_bytes()?)
        }
    }
}

#[cfg(test)]
mod tests {
    use dvalin_cas::LocalCasConfig;

    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn cas_stream_frame_encode_and_decode_roundtrip() -> TestResult {
        let dir_src = tempfile::tempdir()?;
        let dir_dst = tempfile::tempdir()?;
        let src_cas = LocalNvmeCas::new(LocalCasConfig::new(dir_src.path()))?;
        let dst_cas = LocalNvmeCas::new(LocalCasConfig::new(dir_dst.path()))?;

        let blob_data = b"streaming roundtrip payload";
        let blob_id = src_cas.put_blob(blob_data).await?;
        let empty_id = src_cas.put_blob(b"").await?;

        let ids = vec![ObjectId::Blob(blob_id), ObjectId::Blob(empty_id)];
        let sizes = BTreeMap::from([
            (ObjectId::Blob(blob_id), u64::try_from(blob_data.len())?),
            (ObjectId::Blob(empty_id), 0),
        ]);

        let zstd_frames =
            encode_objects_as_frames(&src_cas, &ids, &sizes, ObjectEncoding::Zstd).await?;
        let stored = decode_frames_into_cas(&zstd_frames, &ids, &dst_cas).await?;
        assert_eq!(stored, 2);
        assert_eq!(dst_cas.get_blob(&blob_id).await?, blob_data);
        assert_eq!(dst_cas.get_blob(&empty_id).await?, b"");

        let raw_dir = tempfile::tempdir()?;
        let raw_cas = LocalNvmeCas::new(LocalCasConfig::new(raw_dir.path()))?;
        let raw_frames =
            encode_objects_as_frames(&src_cas, &ids, &sizes, ObjectEncoding::Raw).await?;
        assert_eq!(
            decode_frames_into_cas(&raw_frames, &ids, &raw_cas).await?,
            2
        );
        assert_eq!(raw_cas.get_blob(&blob_id).await?, blob_data);

        // Corrupt URL and missing CA PEM rejected cleanly
        assert!(DvalinClient::new(DvalinClientConfig::new("ftp://bad")).is_err());
        assert!(
            DvalinClient::new(
                DvalinClientConfig::new("https://127.0.0.1:8443")
                    .with_ca_cert_path(Some(dir_src.path().join("missing.pem")))
            )
            .is_err()
        );

        assert!(is_loopback_base_url("http://127.0.0.1:8080")?);
        assert!(is_loopback_base_url("https://localhost:8443")?);
        assert!(is_loopback_base_url("http://[::1]:9000")?);
        assert!(!is_loopback_base_url("https://dvalin.example.com:8443")?);
        Ok(())
    }
}
