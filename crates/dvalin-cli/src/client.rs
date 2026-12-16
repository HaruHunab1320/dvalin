//! Typed `HTTP/2` + `rustls` client for the `dvalind` `v1` API.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::Duration;

use dvalin_cas::{DEFAULT_CHUNK_SIZE, LocalNvmeCas};
use dvalin_core::{
    CasStore, ChangesetId, DvalinError, ObjectId, RefRecord, RepoId, StoredChangeset, Tree, TreeId,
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

/// Configuration options for constructing a [`DvalinClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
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
#[derive(Clone, Debug)]
pub struct DvalinClient {
    http: reqwest::Client,
    base_url: String,
    token: Option<String>,
}

impl DvalinClient {
    /// Builds a new [`DvalinClient`] from `config`, loading optional custom `PEM` CA certificates.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::InvalidInput`] if `base_url` is malformed, [`CliError::NotFound`] if
    /// `ca_cert_path` does not exist, [`CliError::Crypto`] if the `PEM` certificate is invalid, or
    /// [`CliError::Http`] if TLS/client construction fails.
    pub fn new(config: DvalinClientConfig) -> Result<Self> {
        let base_url = config.base_url.trim().trim_end_matches('/').to_owned();
        if base_url.is_empty()
            || (!base_url.starts_with("http://") && !base_url.starts_with("https://"))
        {
            return Err(CliError::InvalidInput(format!(
                "invalid server URL `{}` (expected http:// or https://)",
                config.base_url
            )));
        }

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(config.timeout);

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

    /// Uploads chunked CAS object frames (`POST /v1/cas/put-batch`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn put_batch(&self, frames: &[CasStreamFrame]) -> Result<PutBatchResponse> {
        self.post_json("/v1/cas/put-batch", frames).await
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

    /// Fetches a persisted changeset (`GET /v1/changesets/{repo}/{changeset_id}`).
    ///
    /// # Errors
    ///
    /// Translates HTTP `ApiError` responses or transport/JSON failures into [`CliError`].
    pub async fn get_changeset(
        &self,
        repo: &RepoId,
        changeset_id: &ChangesetId,
    ) -> Result<StoredChangeset> {
        self.get_json(&format!("/v1/changesets/{repo}/{changeset_id}"))
            .await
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
                    let stored = cas.put_blob(&active.bytes).await?;
                    if stored != expected_blob {
                        return Err(CliError::Core(DvalinError::HashMismatch {
                            expected: expected_blob.to_hex(),
                            actual: stored.to_hex(),
                        }));
                    }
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
        Ok(())
    }
}
