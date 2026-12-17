//! Cold object-storage tier (`MemoryColdStore`, `FsColdStore`, `S3ColdStore`) and
//! read-through/write-back [`TieredCas`] orchestration.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use dvalin_core::{BlobId, CasStore, ColdStore, DvalinError, ObjectId, Tree, TreeId};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Method, StatusCode, Url};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;

use crate::error::{CasError, Result};
use crate::local::LocalNvmeCas;

type HmacSha256 = Hmac<Sha256>;

static RUSTLS_PROVIDER_INIT: Once = Once::new();

fn ensure_rustls_provider() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            // Workspace Cargo.toml configures `rustls` with the `ring` feature; `ring::default_provider`
            // was deprecated in rustls 0.23.48 due to lack of post-quantum key exchange.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    });
}

fn object_not_found(id: &ObjectId) -> DvalinError {
    let (entity, key) = match id {
        ObjectId::Blob(blob_id) => ("blob", blob_id.to_hex()),
        ObjectId::Tree(tree_id) => ("tree", tree_id.to_hex()),
    };
    DvalinError::NotFound {
        entity: entity.to_owned(),
        key,
    }
}

/// In-memory [`ColdStore`] implementation for zero-cost local unit and integration tests.
#[derive(Debug, Default)]
pub struct MemoryColdStore {
    objects: RwLock<HashMap<ObjectId, Vec<u8>>>,
}

impl MemoryColdStore {
    /// Creates an empty [`MemoryColdStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of objects currently stored in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self
            .objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.len()
    }

    /// Returns `true` if no objects are stored in memory.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[async_trait]
impl ColdStore for MemoryColdStore {
    async fn put_object(&self, id: &ObjectId, compressed_bytes: &[u8]) -> dvalin_core::Result<()> {
        let mut guard = self
            .objects
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(*id, compressed_bytes.to_vec());
        Ok(())
    }

    async fn get_object(&self, id: &ObjectId) -> dvalin_core::Result<Vec<u8>> {
        let guard = self
            .objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(id).cloned().ok_or_else(|| object_not_found(id))
    }

    async fn head_object(&self, id: &ObjectId) -> dvalin_core::Result<bool> {
        let guard = self
            .objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.contains_key(id))
    }

    async fn delete_object(&self, id: &ObjectId) -> dvalin_core::Result<()> {
        let mut guard = self
            .objects
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(id);
        Ok(())
    }
}

/// Filesystem-backed [`ColdStore`] simulating a cold object bucket locally at zero cloud cost.
#[derive(Debug, Clone)]
pub struct FsColdStore {
    root_dir: PathBuf,
    tmp_dir: PathBuf,
}

impl FsColdStore {
    /// Initializes an [`FsColdStore`] rooted at `root_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] if the bucket directory layout cannot be created.
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self> {
        let root_dir = root_dir.into();
        let tmp_dir = root_dir.join("tmp");
        fs::create_dir_all(root_dir.join("blobs"))?;
        fs::create_dir_all(root_dir.join("trees"))?;
        fs::create_dir_all(&tmp_dir)?;
        Ok(Self { root_dir, tmp_dir })
    }

    /// Returns the root directory of this filesystem cold store.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the sharded object path inside the filesystem cold store.
    #[must_use]
    pub fn object_path(&self, id: &ObjectId) -> PathBuf {
        let hex = id.to_hex();
        let kind = match id {
            ObjectId::Blob(_) => "blobs",
            ObjectId::Tree(_) => "trees",
        };
        self.root_dir
            .join(kind)
            .join(&hex[..2])
            .join(&hex[2..4])
            .join(format!("{hex}.zst"))
    }
}

#[async_trait]
impl ColdStore for FsColdStore {
    async fn put_object(&self, id: &ObjectId, compressed_bytes: &[u8]) -> dvalin_core::Result<()> {
        let target_path = self.object_path(id);
        let tmp_dir = self.tmp_dir.clone();
        let payload = compressed_bytes.to_vec();

        run_cold_blocking(move || {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut tmp_file = NamedTempFile::new_in(&tmp_dir)?;
            tmp_file.write_all(&payload)?;
            tmp_file.flush()?;
            tmp_file.as_file().sync_all()?;
            tmp_file
                .persist(&target_path)
                .map_err(|err| CasError::Io(err.error))?;
            Ok(())
        })
        .await
        .map_err(DvalinError::from)
    }

    async fn get_object(&self, id: &ObjectId) -> dvalin_core::Result<Vec<u8>> {
        let id = *id;
        let target_path = self.object_path(&id);
        run_cold_blocking(move || match fs::read(&target_path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                Err(CasError::Core(object_not_found(&id)))
            }
            Err(err) => Err(CasError::Io(err)),
        })
        .await
        .map_err(DvalinError::from)
    }

    async fn head_object(&self, id: &ObjectId) -> dvalin_core::Result<bool> {
        let target_path = self.object_path(id);
        run_cold_blocking(move || Ok(target_path.try_exists()?))
            .await
            .map_err(DvalinError::from)
    }

    async fn delete_object(&self, id: &ObjectId) -> dvalin_core::Result<()> {
        let target_path = self.object_path(id);
        run_cold_blocking(move || match fs::remove_file(&target_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(CasError::Io(err)),
        })
        .await
        .map_err(DvalinError::from)
    }
}

/// Configuration for [`S3ColdStore`] targeting any `S3`-compatible HTTP/HTTPS endpoint
/// (`AWS S3`, `Cloudflare R2`, `MinIO`, or local mock servers).
#[derive(Clone, PartialEq, Eq)]
pub struct S3ColdStoreConfig {
    /// Base endpoint URL (e.g. `http://127.0.0.1:9000` or `https://s3.us-east-1.amazonaws.com`).
    pub endpoint: String,
    /// Signing region (e.g. `us-east-1` or `auto`).
    pub region: String,
    /// Target bucket name.
    pub bucket: String,
    /// Optional key prefix inside the bucket (leading/trailing `/` trimmed automatically).
    pub prefix: String,
    /// Access key ID for `AWS SigV4`.
    pub access_key: String,
    /// Secret access key for `AWS SigV4`.
    pub secret_key: String,
    /// When `true`, encodes bucket as the first path segment (`/<bucket>/<key>`); when `false`,
    /// prepends `<bucket>.` to the endpoint hostname.
    pub force_path_style: bool,
}

impl fmt::Debug for S3ColdStoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3ColdStoreConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("access_key", &self.access_key)
            .field("secret_key", &"[REDACTED]")
            .field("force_path_style", &self.force_path_style)
            .finish()
    }
}

/// Signed `AWS SigV4` request metadata produced by [`S3ColdStore::sign_request_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedS3Headers {
    /// Canonical `Host` header value (`host` or `host:port`).
    pub host: String,
    /// `x-amz-date` timestamp (`YYYYMMDDTHHMMSSZ`).
    pub amz_date: String,
    /// Lowercase hex `SHA-256` digest of the payload (`x-amz-content-sha256`).
    pub payload_sha256: String,
    /// Complete `AWS4-HMAC-SHA256` `Authorization` header value.
    pub authorization: String,
}

/// `S3`-compatible [`ColdStore`] client using `reqwest`, `rustls`, and pure-Rust `AWS SigV4`
/// (`sha2` + `hmac`).
#[derive(Debug, Clone)]
pub struct S3ColdStore {
    config: S3ColdStoreConfig,
    base_url: Url,
    client: Client,
}

impl S3ColdStore {
    /// Validates `config` and constructs a new [`S3ColdStore`].
    ///
    /// Installs the `rustls` `ring` `CryptoProvider` once if no default provider is configured.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ColdStorage`] if configuration fields are invalid or [`CasError::Http`]
    /// if building the `reqwest::Client` fails.
    pub fn new(config: S3ColdStoreConfig) -> Result<Self> {
        if config.bucket.trim().is_empty() {
            return Err(CasError::ColdStorage(
                "S3 bucket name must not be empty".to_owned(),
            ));
        }
        if config.region.trim().is_empty() {
            return Err(CasError::ColdStorage(
                "S3 region must not be empty".to_owned(),
            ));
        }
        if config.access_key.is_empty() || config.secret_key.is_empty() {
            return Err(CasError::ColdStorage(
                "S3 access_key and secret_key must not be empty".to_owned(),
            ));
        }

        let base_url = Url::parse(&config.endpoint).map_err(|err| {
            CasError::ColdStorage(format!(
                "invalid S3 endpoint URL `{}`: {err}",
                config.endpoint
            ))
        })?;
        if base_url.host_str().is_none() {
            return Err(CasError::ColdStorage(format!(
                "S3 endpoint `{}` has no host",
                config.endpoint
            )));
        }

        ensure_rustls_provider();
        let client = Client::builder().build()?;

        Ok(Self {
            config,
            base_url,
            client,
        })
    }

    /// Returns the configuration used by this `S3` store.
    #[must_use]
    pub fn config(&self) -> &S3ColdStoreConfig {
        &self.config
    }

    /// Computes the object key inside the configured bucket for `id`.
    #[must_use]
    pub fn object_key(&self, id: &ObjectId) -> String {
        let hex = id.to_hex();
        let kind = match id {
            ObjectId::Blob(_) => "blobs",
            ObjectId::Tree(_) => "trees",
        };
        let clean_prefix = self.config.prefix.trim_matches('/');
        if clean_prefix.is_empty() {
            format!("{kind}/{}/{}/{hex}.zst", &hex[..2], &hex[2..4])
        } else {
            format!(
                "{clean_prefix}/{kind}/{}/{}/{hex}.zst",
                &hex[..2],
                &hex[2..4]
            )
        }
    }

    /// Builds the target request [`Url`] and pure-Rust `AWS SigV4` headers for `method`, `id`,
    /// `payload`, and `timestamp`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ColdStorage`] if URL construction or HMAC key derivation fails.
    pub fn sign_request_at(
        &self,
        method: &Method,
        id: &ObjectId,
        payload: &[u8],
        timestamp: SystemTime,
    ) -> Result<(Url, SignedS3Headers)> {
        let url = self.object_url(id)?;
        let host = host_header_for_url(&url)?;
        let unix_secs = timestamp
            .duration_since(UNIX_EPOCH)
            .map_err(|err| CasError::ColdStorage(format!("system clock before UNIX_EPOCH: {err}")))?
            .as_secs();
        let (date_stamp, amz_date) = format_sigv4_timestamp(unix_secs);
        let payload_sha256 = hex::encode(Sha256::digest(payload));

        let canonical_uri = encode_uri_path(url.path());
        let canonical_query = canonicalize_query(url.query());
        let canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";

        let canonical_request = format!(
            "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}",
            method.as_str()
        );
        let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

        let signing_key = derive_sigv4_signing_key(
            &self.config.secret_key,
            &date_stamp,
            &self.config.region,
            "s3",
        )?;
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.config.access_key
        );

        Ok((
            url,
            SignedS3Headers {
                host,
                amz_date,
                payload_sha256,
                authorization,
            },
        ))
    }

    fn object_url(&self, id: &ObjectId) -> Result<Url> {
        let mut url = self.base_url.clone();
        let base_path = url.path().trim_end_matches('/').to_owned();
        let key = self.object_key(id);

        if self.config.force_path_style {
            let full_path = if base_path.is_empty() {
                format!("/{}/{key}", self.config.bucket)
            } else {
                format!("{base_path}/{}/{key}", self.config.bucket)
            };
            url.set_path(&full_path);
        } else {
            let host = url
                .host_str()
                .ok_or_else(|| CasError::ColdStorage("S3 endpoint missing host".to_owned()))?;
            let virtual_host = format!("{}.{host}", self.config.bucket);
            url.set_host(Some(&virtual_host)).map_err(|err| {
                CasError::ColdStorage(format!("invalid virtual-hosted bucket host: {err}"))
            })?;
            let full_path = if base_path.is_empty() {
                format!("/{key}")
            } else {
                format!("{base_path}/{key}")
            };
            url.set_path(&full_path);
        }

        Ok(url)
    }

    async fn send_signed(
        &self,
        method: Method,
        id: &ObjectId,
        body: Vec<u8>,
    ) -> std::result::Result<reqwest::Response, CasError> {
        let (url, headers) = self.sign_request_at(&method, id, &body, SystemTime::now())?;
        let mut builder = self
            .client
            .request(method.clone(), url)
            .header("x-amz-date", headers.amz_date)
            .header("x-amz-content-sha256", headers.payload_sha256)
            .header(reqwest::header::AUTHORIZATION, headers.authorization);

        if method == Method::PUT {
            builder = builder.body(body);
        }

        let response = builder.send().await?;
        Ok(response)
    }
}

#[async_trait]
impl ColdStore for S3ColdStore {
    async fn put_object(&self, id: &ObjectId, compressed_bytes: &[u8]) -> dvalin_core::Result<()> {
        let resp = self
            .send_signed(Method::PUT, id, compressed_bytes.to_vec())
            .await
            .map_err(DvalinError::from)?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let detail = resp.text().await.unwrap_or_default();
            Err(DvalinError::Storage(format!(
                "S3 PUT `{}` failed with status {status}: {detail}",
                self.object_key(id)
            )))
        }
    }

    async fn get_object(&self, id: &ObjectId) -> dvalin_core::Result<Vec<u8>> {
        let resp = self
            .send_signed(Method::GET, id, Vec::new())
            .await
            .map_err(DvalinError::from)?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(object_not_found(id));
        }
        if status.is_success() {
            let bytes = resp
                .bytes()
                .await
                .map_err(|err| DvalinError::Storage(format!("S3 GET body read failed: {err}")))?;
            Ok(bytes.to_vec())
        } else {
            let detail = resp.text().await.unwrap_or_default();
            Err(DvalinError::Storage(format!(
                "S3 GET `{}` failed with status {status}: {detail}",
                self.object_key(id)
            )))
        }
    }

    async fn head_object(&self, id: &ObjectId) -> dvalin_core::Result<bool> {
        let resp = self
            .send_signed(Method::HEAD, id, Vec::new())
            .await
            .map_err(DvalinError::from)?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            Ok(false)
        } else if status.is_success() {
            Ok(true)
        } else {
            Err(DvalinError::Storage(format!(
                "S3 HEAD `{}` failed with status {status}",
                self.object_key(id)
            )))
        }
    }

    async fn delete_object(&self, id: &ObjectId) -> dvalin_core::Result<()> {
        let resp = self
            .send_signed(Method::DELETE, id, Vec::new())
            .await
            .map_err(DvalinError::from)?;
        let status = resp.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            let detail = resp.text().await.unwrap_or_default();
            Err(DvalinError::Storage(format!(
                "S3 DELETE `{}` failed with status {status}: {detail}",
                self.object_key(id)
            )))
        }
    }
}

/// Write policy governing when objects stored in [`TieredCas`] are uploaded to [`ColdStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ColdWritePolicy {
    /// Synchronously upload compressed object bytes to [`ColdStore`] during `put_blob` /
    /// `put_tree`.
    #[default]
    WriteThrough,
    /// Return immediately after durable local `NVMe` persistence and enqueue an asynchronous
    /// background upload to [`ColdStore`].
    AsyncWriteBack,
}

/// Configuration for [`TieredCas`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TieredCasConfig {
    /// Cold-tier write propagation policy.
    pub write_policy: ColdWritePolicy,
}

impl TieredCasConfig {
    /// Creates a [`TieredCasConfig`] with the specified `write_policy`.
    #[must_use]
    pub const fn new(write_policy: ColdWritePolicy) -> Self {
        Self { write_policy }
    }
}

#[derive(Default)]
struct OffloadQueue {
    tasks: JoinSet<dvalin_core::Result<()>>,
    first_error: Option<DvalinError>,
}

/// Two-tier CAS combining a fast local [`LocalNvmeCas`] hot tier with an authoritative
/// [`ColdStore`] tier.
///
/// On local `NVMe` miss, [`TieredCas`] downloads compressed bytes from [`ColdStore`],
/// decompresses and verifies the `BLAKE3` digest before writing to `NVMe` (rejecting corrupted
/// cold objects with [`DvalinError::HashMismatch`]), and populates the local store and LRU cache.
#[derive(Clone)]
pub struct TieredCas {
    local: LocalNvmeCas,
    cold: Arc<dyn ColdStore>,
    config: TieredCasConfig,
    offloads: Arc<AsyncMutex<OffloadQueue>>,
}

impl fmt::Debug for TieredCas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TieredCas")
            .field("local", &self.local)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl TieredCas {
    /// Constructs a [`TieredCas`] wrapping `local` and `cold` using `config`.
    #[must_use]
    pub fn new(local: LocalNvmeCas, cold: Arc<dyn ColdStore>, config: TieredCasConfig) -> Self {
        Self {
            local,
            cold,
            config,
            offloads: Arc::new(AsyncMutex::new(OffloadQueue::default())),
        }
    }

    /// Returns a reference to the local `NVMe` tier.
    #[must_use]
    pub const fn local(&self) -> &LocalNvmeCas {
        &self.local
    }

    /// Returns a reference to the configured [`ColdStore`] backend.
    #[must_use]
    pub const fn cold(&self) -> &Arc<dyn ColdStore> {
        &self.cold
    }

    /// Returns the active [`TieredCasConfig`].
    #[must_use]
    pub const fn config(&self) -> &TieredCasConfig {
        &self.config
    }

    /// Awaits completion of all queued [`ColdWritePolicy::AsyncWriteBack`] cold uploads.
    ///
    /// # Errors
    ///
    /// Returns the first error reported by any queued background upload task.
    pub async fn flush_offloads(&self) -> Result<()> {
        let (mut tasks, mut first_error) = {
            let mut queue = self.offloads.lock().await;
            (std::mem::take(&mut queue.tasks), queue.first_error.take())
        };

        while let Some(joined) = tasks.join_next().await {
            let outcome = match joined {
                Ok(inner) => inner,
                Err(join_err) => Err(DvalinError::Storage(format!(
                    "async cold offload task failed: {join_err}"
                ))),
            };
            if let Err(err) = outcome
                && first_error.is_none()
            {
                first_error = Some(err);
            }
        }

        if let Some(err) = first_error {
            return Err(CasError::Core(err));
        }
        Ok(())
    }

    async fn propagate_write(&self, obj_id: ObjectId) -> dvalin_core::Result<()> {
        match self.config.write_policy {
            ColdWritePolicy::WriteThrough => {
                let compressed = self
                    .local
                    .get_compressed_object(&obj_id)
                    .await
                    .map_err(DvalinError::from)?;
                self.cold.put_object(&obj_id, &compressed).await
            }
            ColdWritePolicy::AsyncWriteBack => {
                let local = self.local.clone();
                let cold = Arc::clone(&self.cold);
                let mut queue = self.offloads.lock().await;

                while let Some(completed) = queue.tasks.try_join_next() {
                    let outcome = match completed {
                        Ok(inner) => inner,
                        Err(join_err) => Err(DvalinError::Storage(format!(
                            "async cold offload task failed: {join_err}"
                        ))),
                    };
                    if let Err(err) = outcome
                        && queue.first_error.is_none()
                    {
                        queue.first_error = Some(err);
                    }
                }

                queue.tasks.spawn(async move {
                    let compressed = local
                        .get_compressed_object(&obj_id)
                        .await
                        .map_err(DvalinError::from)?;
                    cold.put_object(&obj_id, &compressed).await
                });
                Ok(())
            }
        }
    }

    async fn fetch_and_populate_from_cold(
        &self,
        obj_id: &ObjectId,
    ) -> dvalin_core::Result<Vec<u8>> {
        let compressed = self.cold.get_object(obj_id).await?;
        self.local
            .put_compressed_object_verified(obj_id, &compressed)
            .await
            .map_err(DvalinError::from)
    }
}

#[async_trait]
impl CasStore for TieredCas {
    async fn put_blob(&self, data: &[u8]) -> dvalin_core::Result<BlobId> {
        let id = self.local.put_blob(data).await?;
        self.propagate_write(ObjectId::Blob(id)).await?;
        Ok(id)
    }

    async fn put_blobs_batch(&self, blobs: &[Vec<u8>]) -> dvalin_core::Result<Vec<BlobId>> {
        let ids = self.local.put_blobs_batch(blobs).await?;
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        for &id in &ids {
            let obj_id = ObjectId::Blob(id);
            if seen.insert(obj_id) {
                self.propagate_write(obj_id).await?;
            }
        }
        Ok(ids)
    }

    async fn get_blob(&self, id: &BlobId) -> dvalin_core::Result<Vec<u8>> {
        match self.local.get_blob(id).await {
            Ok(bytes) => Ok(bytes),
            Err(DvalinError::NotFound { .. }) => {
                self.fetch_and_populate_from_cold(&ObjectId::Blob(*id))
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn has_blob(&self, id: &BlobId) -> dvalin_core::Result<bool> {
        self.has_object(&ObjectId::Blob(*id)).await
    }

    async fn put_tree(&self, tree: &Tree) -> dvalin_core::Result<TreeId> {
        let id = self.local.put_tree(tree).await?;
        self.propagate_write(ObjectId::Tree(id)).await?;
        Ok(id)
    }

    async fn put_trees_batch(&self, trees: &[Tree]) -> dvalin_core::Result<Vec<TreeId>> {
        let ids = self.local.put_trees_batch(trees).await?;
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        for &id in &ids {
            let obj_id = ObjectId::Tree(id);
            if seen.insert(obj_id) {
                self.propagate_write(obj_id).await?;
            }
        }
        Ok(ids)
    }

    async fn get_tree(&self, id: &TreeId) -> dvalin_core::Result<Tree> {
        match self.local.get_tree(id).await {
            Ok(tree) => Ok(tree),
            Err(DvalinError::NotFound { .. }) => {
                let plain = self
                    .fetch_and_populate_from_cold(&ObjectId::Tree(*id))
                    .await?;
                Tree::from_canonical_bytes(&plain)
            }
            Err(err) => Err(err),
        }
    }

    async fn has_object(&self, id: &ObjectId) -> dvalin_core::Result<bool> {
        if self.local.has_object(id).await? {
            return Ok(true);
        }
        self.cold.head_object(id).await
    }

    async fn has_many(&self, ids: &[ObjectId]) -> dvalin_core::Result<Vec<bool>> {
        let mut present = self.local.has_many(ids).await?;
        for (id, slot) in ids.iter().zip(present.iter_mut()) {
            if !*slot && self.cold.head_object(id).await? {
                *slot = true;
            }
        }
        Ok(present)
    }
}

async fn run_cold_blocking<F, T>(f: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|err| {
        CasError::Io(io::Error::other(format!(
            "cold blocking task failed: {err}"
        )))
    })?
}

fn host_header_for_url(url: &Url) -> Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| CasError::ColdStorage("URL has no host".to_owned()))?;
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|err| CasError::ColdStorage(format!("HMAC initialization error: {err}")))?;
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn derive_sigv4_signing_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<[u8; 32]> {
    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    hmac_sha256(&k_service, b"aws4_request")
}

fn encode_uri_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if is_unreserved_sigv4_byte(byte) || byte == b'/' {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if is_unreserved_sigv4_byte(byte) {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

const fn is_unreserved_sigv4_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}

fn canonicalize_query(raw_query: Option<&str>) -> String {
    let Some(query) = raw_query else {
        return String::new();
    };
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            (encode_uri_component(k), encode_uri_component(v))
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn format_sigv4_timestamp(unix_secs: u64) -> (String, String) {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

const fn civil_from_days(days_since_unix_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}
