//! Local `NVMe` two-level hex-sharded `BLAKE3` + `zstd` CAS with bounded LRU hot cache.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use async_trait::async_trait;
use dvalin_core::{
    BLOB_DOMAIN_PREFIX, BlobId, CasStore, DvalinError, ObjectId, TREE_DOMAIN_PREFIX, Tree, TreeId,
};
use lru::LruCache;
use tempfile::NamedTempFile;

use crate::error::{CasError, Result};

const DEFAULT_ZSTD_LEVEL: i32 = 3;
const DEFAULT_MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_CACHE_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const STREAM_VERIFY_BUF_BYTES: usize = 64 * 1024;

/// Configuration for [`LocalNvmeCas`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCasConfig {
    /// Root directory containing `blobs/`, `trees/`, and `tmp/`.
    pub root_dir: PathBuf,
    /// Zstandard (`zstd`) compression level used when storing objects.
    pub zstd_level: i32,
    /// When `true`, decompressing from `NVMe` verifies `BLAKE3` digests and rejects corrupt payloads.
    pub strict_read_verify: bool,
    /// Maximum total uncompressed payload bytes retained in the in-memory LRU hot cache.
    pub max_cache_bytes: usize,
    /// Maximum uncompressed byte size of a single entry eligible for the hot cache.
    pub max_cache_entry_bytes: usize,
    /// Maximum uncompressed byte size allowed when decompressing a `zstd` object.
    pub max_decompressed_bytes: usize,
}

impl LocalCasConfig {
    /// Creates a [`LocalCasConfig`] rooted at `root_dir` with sensible local-NVMe defaults.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            zstd_level: DEFAULT_ZSTD_LEVEL,
            strict_read_verify: true,
            max_cache_bytes: DEFAULT_MAX_CACHE_BYTES,
            max_cache_entry_bytes: DEFAULT_MAX_CACHE_ENTRY_BYTES,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
        }
    }
}

/// Snapshot of in-memory LRU hot cache and disk read statistics for [`LocalNvmeCas`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CasCacheStats {
    /// Number of object reads served directly from the in-memory LRU hot cache.
    pub hits: u64,
    /// Number of object reads served from `NVMe` disk after missing the in-memory LRU cache.
    pub disk_hits: u64,
    /// Number of object reads that missed the in-memory LRU hot cache.
    pub misses: u64,
    /// Current number of cached objects.
    pub entries: usize,
    /// Current total uncompressed bytes held in the hot cache.
    pub bytes_used: usize,
}

struct HotCacheState {
    entries: LruCache<ObjectId, Arc<Vec<u8>>>,
    bytes_used: usize,
    hits: u64,
    disk_hits: u64,
    misses: u64,
}

impl fmt::Debug for HotCacheState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HotCacheState")
            .field("entries", &self.entries.len())
            .field("bytes_used", &self.bytes_used)
            .field("hits", &self.hits)
            .field("disk_hits", &self.disk_hits)
            .field("misses", &self.misses)
            .finish()
    }
}

#[derive(Debug)]
struct LocalCasInner {
    config: LocalCasConfig,
    tmp_dir: PathBuf,
    cache: Mutex<HotCacheState>,
}

/// Local `NVMe` content-addressed store using two-level hex sharding, `zstd` compression,
/// atomic temp-file writes, and a bounded-byte in-memory LRU hot cache.
#[derive(Clone, Debug)]
pub struct LocalNvmeCas {
    inner: Arc<LocalCasInner>,
}

impl LocalNvmeCas {
    /// Opens or initializes a local `NVMe` CAS directory layout at `config.root_dir`.
    ///
    /// Creates `blobs/`, `trees/`, and `tmp/` subdirectories if they do not exist.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] if directory creation fails.
    pub fn new(config: LocalCasConfig) -> Result<Self> {
        let blobs_dir = config.root_dir.join("blobs");
        let trees_dir = config.root_dir.join("trees");
        let tmp_dir = config.root_dir.join("tmp");

        fs::create_dir_all(&blobs_dir)?;
        fs::create_dir_all(&trees_dir)?;
        fs::create_dir_all(&tmp_dir)?;

        let cache = HotCacheState {
            entries: LruCache::unbounded(),
            bytes_used: 0,
            hits: 0,
            disk_hits: 0,
            misses: 0,
        };

        Ok(Self {
            inner: Arc::new(LocalCasInner {
                config,
                tmp_dir,
                cache: Mutex::new(cache),
            }),
        })
    }

    /// Returns the configuration used by this store.
    #[must_use]
    pub fn config(&self) -> &LocalCasConfig {
        &self.inner.config
    }

    /// Returns the temporary staging directory (`<root>/tmp`) used for atomic writes.
    #[must_use]
    pub fn tmp_dir(&self) -> &Path {
        &self.inner.tmp_dir
    }

    /// Computes the two-level sharded path for `id`:
    /// `<root>/blobs/<ab>/<cd>/<64-hex>.zst` or `<root>/trees/<ab>/<cd>/<64-hex>.zst`.
    #[must_use]
    pub fn shard_path(&self, id: &ObjectId) -> PathBuf {
        shard_path_for(&self.inner.config.root_dir, id)
    }

    /// Returns a consistent snapshot of the in-memory hot cache metrics.
    #[must_use]
    pub fn stats(&self) -> CasCacheStats {
        let state = self
            .inner
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        CasCacheStats {
            hits: state.hits,
            disk_hits: state.disk_hits,
            misses: state.misses,
            entries: state.entries.len(),
            bytes_used: state.bytes_used,
        }
    }

    /// Evicts all entries from the in-memory LRU hot cache while keeping cumulative hit/miss
    /// counters intact.
    pub fn clear_cache(&self) {
        let mut state = self
            .inner
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.entries.clear();
        state.bytes_used = 0;
    }

    /// Stores pre-compressed `zstd` object bytes after decompressing and verifying that their
    /// `BLAKE3` digest matches `id`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Decompression`] if the decompressed payload exceeds
    /// [`LocalCasConfig::max_decompressed_bytes`], [`CasError::HashMismatch`] if decompression fails
    /// due to payload corruption or the digest does not match `id`, or [`CasError::Io`] on
    /// filesystem failure.
    pub async fn put_compressed_object(
        &self,
        id: &ObjectId,
        compressed_bytes: &[u8],
    ) -> Result<()> {
        let _ = self
            .put_compressed_object_verified(id, compressed_bytes)
            .await?;
        Ok(())
    }

    /// Stores pre-compressed `zstd` bytes after verifying their `BLAKE3` digest against `id`,
    /// returning the verified uncompressed payload.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Decompression`] if the decompressed payload exceeds
    /// [`LocalCasConfig::max_decompressed_bytes`], [`CasError::HashMismatch`] on digest or payload
    /// corruption, or [`CasError::Io`] on filesystem failure.
    pub(crate) async fn put_compressed_object_verified(
        &self,
        id: &ObjectId,
        compressed_bytes: &[u8],
    ) -> Result<Vec<u8>> {
        let id = *id;
        let compressed = compressed_bytes.to_vec();
        let root_dir = self.inner.config.root_dir.clone();
        let tmp_dir = self.inner.tmp_dir.clone();
        let max_bytes = self.inner.config.max_decompressed_bytes;

        let plain = run_blocking(move || {
            let plain = decompress_and_verify(&id, &compressed, true, max_bytes)?;
            let target_path = shard_path_for(&root_dir, &id);
            if target_path.try_exists()? && touch_shard_mtime(&target_path)? {
                match verify_compressed_file_sync(&id, &target_path) {
                    Ok(()) => return Ok(plain),
                    Err(CasError::NotFound { .. }) => {}
                    Err(err) => return Err(err),
                }
            }
            write_compressed_atomic_sync(&id, &compressed, &tmp_dir, &target_path)?;
            Ok(plain)
        })
        .await?;

        let shared = Arc::new(plain);
        self.cache_insert(id, Arc::clone(&shared));
        Ok((*shared).clone())
    }

    /// Reads the raw `zstd`-compressed bytes for `id` from `NVMe`.
    ///
    /// When [`LocalCasConfig::strict_read_verify`] is enabled, verifies the streaming `BLAKE3`
    /// digest of the decompressed payload before returning the compressed bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::NotFound`] if the object is absent, [`CasError::HashMismatch`] on
    /// corruption during strict verification, or [`CasError::Io`] on filesystem failure.
    pub async fn get_compressed_object(&self, id: &ObjectId) -> Result<Vec<u8>> {
        let id = *id;
        let target_path = self.shard_path(&id);
        let strict = self.inner.config.strict_read_verify;

        let compressed = run_blocking(move || {
            let compressed = match fs::read(&target_path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return Err(not_found_error(&id));
                }
                Err(err) => return Err(CasError::Io(err)),
            };

            if strict {
                verify_compressed_bytes_sync(&id, &compressed)?;
            }

            Ok(compressed)
        })
        .await?;

        self.record_disk_hit();
        Ok(compressed)
    }

    pub(crate) async fn finish_and_persist_encoder(
        &self,
        id: &ObjectId,
        encoder: zstd::Encoder<'static, NamedTempFile>,
    ) -> Result<()> {
        let id = *id;
        let target_path = self.shard_path(&id);
        run_blocking(move || {
            let tmp_file = encoder
                .finish()
                .map_err(|err| CasError::Compression(err.to_string()))?;
            persist_temp_file_sync(&id, tmp_file, &target_path)
        })
        .await
    }

    fn record_disk_hit(&self) {
        let mut state = self
            .inner
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.disk_hits = state.disk_hits.saturating_add(1);
    }

    fn cache_get(&self, id: &ObjectId) -> Option<Arc<Vec<u8>>> {
        let mut state = self
            .inner
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(val) = state.entries.get(id).cloned() {
            state.hits += 1;
            Some(val)
        } else {
            state.misses += 1;
            None
        }
    }

    fn cache_insert(&self, id: ObjectId, value: Arc<Vec<u8>>) {
        let entry_len = value.len();
        let max_bytes = self.inner.config.max_cache_bytes;
        let max_entry_bytes = self.inner.config.max_cache_entry_bytes;

        if max_bytes == 0 || entry_len > max_entry_bytes || entry_len > max_bytes {
            return;
        }

        let mut state = self
            .inner
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = state.entries.pop(&id) {
            state.bytes_used = state.bytes_used.saturating_sub(existing.len());
        }

        while state.bytes_used.saturating_add(entry_len) > max_bytes {
            if let Some((_, evicted)) = state.entries.pop_lru() {
                state.bytes_used = state.bytes_used.saturating_sub(evicted.len());
            } else {
                break;
            }
        }

        state.bytes_used = state.bytes_used.saturating_add(entry_len);
        state.entries.put(id, value);
    }

    async fn put_plain_object(&self, id: ObjectId, payload: Arc<Vec<u8>>) -> Result<()> {
        let root_dir = self.inner.config.root_dir.clone();
        let tmp_dir = self.inner.tmp_dir.clone();
        let zstd_level = self.inner.config.zstd_level;
        let payload_for_disk = Arc::clone(&payload);

        run_blocking(move || {
            let target_path = shard_path_for(&root_dir, &id);
            if target_path.try_exists()? && touch_shard_mtime(&target_path)? {
                match verify_compressed_file_sync(&id, &target_path) {
                    Ok(()) => return Ok(()),
                    Err(CasError::NotFound { .. }) => {}
                    Err(err) => return Err(err),
                }
            }

            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }

            let tmp_file = NamedTempFile::new_in(&tmp_dir)?;
            let mut encoder = zstd::Encoder::new(tmp_file, zstd_level)
                .map_err(|err| CasError::Compression(err.to_string()))?;
            encoder
                .write_all(&payload_for_disk)
                .map_err(|err| CasError::Compression(err.to_string()))?;
            let tmp_file = encoder
                .finish()
                .map_err(|err| CasError::Compression(err.to_string()))?;

            persist_temp_file_sync(&id, tmp_file, &target_path)
        })
        .await?;

        self.cache_insert(id, payload);
        Ok(())
    }

    async fn get_plain_object(&self, id: ObjectId) -> Result<Vec<u8>> {
        if let Some(cached) = self.cache_get(&id) {
            return Ok((*cached).clone());
        }

        let target_path = self.shard_path(&id);
        let strict = self.inner.config.strict_read_verify;
        let max_bytes = self.inner.config.max_decompressed_bytes;

        let plain = run_blocking(move || {
            let compressed = match fs::read(&target_path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return Err(not_found_error(&id));
                }
                Err(err) => return Err(CasError::Io(err)),
            };

            decompress_and_verify(&id, &compressed, strict, max_bytes)
        })
        .await?;

        self.record_disk_hit();
        let shared = Arc::new(plain);
        self.cache_insert(id, Arc::clone(&shared));
        Ok((*shared).clone())
    }
}

#[async_trait]
impl CasStore for LocalNvmeCas {
    async fn put_blob(&self, data: &[u8]) -> dvalin_core::Result<BlobId> {
        let id = BlobId::hash_bytes(data);
        let obj_id = ObjectId::Blob(id);
        let payload = Arc::new(data.to_vec());
        self.put_plain_object(obj_id, payload)
            .await
            .map_err(DvalinError::from)?;
        Ok(id)
    }

    async fn get_blob(&self, id: &BlobId) -> dvalin_core::Result<Vec<u8>> {
        self.get_plain_object(ObjectId::Blob(*id))
            .await
            .map_err(DvalinError::from)
    }

    async fn has_blob(&self, id: &BlobId) -> dvalin_core::Result<bool> {
        self.has_object(&ObjectId::Blob(*id)).await
    }

    async fn put_tree(&self, tree: &Tree) -> dvalin_core::Result<TreeId> {
        let canonical = tree.canonical_bytes()?;
        let id = TreeId::hash_canonical(&canonical);
        let obj_id = ObjectId::Tree(id);
        let payload = Arc::new(canonical);
        self.put_plain_object(obj_id, payload)
            .await
            .map_err(DvalinError::from)?;
        Ok(id)
    }

    async fn get_tree(&self, id: &TreeId) -> dvalin_core::Result<Tree> {
        let canonical = self
            .get_plain_object(ObjectId::Tree(*id))
            .await
            .map_err(DvalinError::from)?;
        Tree::from_canonical_bytes(&canonical)
    }

    async fn has_object(&self, id: &ObjectId) -> dvalin_core::Result<bool> {
        let target_path = self.shard_path(id);
        run_blocking(move || {
            if target_path.try_exists()? {
                return touch_shard_mtime(&target_path);
            }
            Ok(false)
        })
        .await
        .map_err(DvalinError::from)
    }

    async fn has_many(&self, ids: &[ObjectId]) -> dvalin_core::Result<Vec<bool>> {
        let paths: Vec<PathBuf> = ids.iter().map(|id| self.shard_path(id)).collect();
        run_blocking(move || {
            let mut present = Vec::with_capacity(paths.len());
            for path in paths {
                let exists = if path.try_exists()? {
                    touch_shard_mtime(&path)?
                } else {
                    false
                };
                present.push(exists);
            }
            Ok(present)
        })
        .await
        .map_err(DvalinError::from)
    }
}

fn shard_path_for(root_dir: &Path, id: &ObjectId) -> PathBuf {
    let hex = id.to_hex();
    let kind_dir = match id {
        ObjectId::Blob(_) => "blobs",
        ObjectId::Tree(_) => "trees",
    };
    root_dir
        .join(kind_dir)
        .join(&hex[..2])
        .join(&hex[2..4])
        .join(format!("{hex}.zst"))
}

pub(crate) fn not_found_error(id: &ObjectId) -> CasError {
    let (entity, key) = match id {
        ObjectId::Blob(blob_id) => ("blob", blob_id.to_hex()),
        ObjectId::Tree(tree_id) => ("tree", tree_id.to_hex()),
    };
    CasError::NotFound {
        entity: entity.to_owned(),
        key,
    }
}

async fn run_blocking<F, T>(f: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| CasError::Io(io::Error::other(format!("blocking CAS task failed: {err}"))))?
}

fn write_compressed_atomic_sync(
    id: &ObjectId,
    compressed: &[u8],
    tmp_dir: &Path,
    target_path: &Path,
) -> Result<()> {
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_file = NamedTempFile::new_in(tmp_dir)?;
    tmp_file.write_all(compressed)?;
    tmp_file.flush()?;
    persist_temp_file_sync(id, tmp_file, target_path)
}

fn persist_temp_file_sync(
    id: &ObjectId,
    tmp_file: NamedTempFile,
    target_path: &Path,
) -> Result<()> {
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    tmp_file.as_file().sync_all()?;

    match tmp_file.persist_noclobber(target_path) {
        Ok(file) => {
            drop(file);
            sync_parent_dir(target_path)
        }
        Err(persist_err) if persist_err.error.kind() == io::ErrorKind::AlreadyExists => {
            drop(persist_err.file);
            let _ = touch_shard_mtime(target_path)?;
            verify_compressed_file_sync(id, target_path)
        }
        Err(persist_err) => Err(CasError::Io(persist_err.error)),
    }
}

fn sync_parent_dir(target_path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        match File::open(parent) {
            Ok(dir) => match dir.sync_all() {
                Ok(()) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                    ) => {}
                Err(err) => return Err(CasError::Io(err)),
            },
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) => {}
            Err(err) => return Err(CasError::Io(err)),
        }
    }
    #[cfg(not(unix))]
    let _ = target_path;
    Ok(())
}

fn touch_shard_mtime(path: &Path) -> Result<bool> {
    let file = match OpenOptions::new().write(true).open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => match File::open(path) {
            Ok(ro_file) => ro_file,
            Err(ro_err) if ro_err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(CasError::Io(err)),
        },
        Err(err) => return Err(CasError::Io(err)),
    };
    match file.set_modified(SystemTime::now()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CasError::Io(err)),
    }
}

pub(crate) fn verify_plain_digest(expected: &ObjectId, plain: &[u8]) -> Result<()> {
    match expected {
        ObjectId::Blob(expected_blob) => {
            let actual = BlobId::hash_bytes(plain);
            if actual != *expected_blob {
                return Err(CasError::HashMismatch {
                    expected: expected_blob.to_hex(),
                    actual: actual.to_hex(),
                });
            }
        }
        ObjectId::Tree(expected_tree) => {
            let actual = TreeId::hash_canonical(plain);
            if actual != *expected_tree {
                return Err(CasError::HashMismatch {
                    expected: expected_tree.to_hex(),
                    actual: actual.to_hex(),
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn decompress_and_verify(
    expected: &ObjectId,
    compressed: &[u8],
    strict_verify: bool,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if compressed.is_empty() {
        return Err(if strict_verify {
            CasError::HashMismatch {
                expected: expected.to_hex(),
                actual: "empty-zstd-payload".to_owned(),
            }
        } else {
            CasError::Decompression("empty zstd payload".to_owned())
        });
    }

    let decoder = zstd::stream::read::Decoder::new(compressed).map_err(|err| {
        if strict_verify && err.kind() != io::ErrorKind::OutOfMemory {
            CasError::HashMismatch {
                expected: expected.to_hex(),
                actual: format!("corrupt-zstd:{err}"),
            }
        } else {
            CasError::Decompression(err.to_string())
        }
    })?;

    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut limited = decoder.take(limit);
    let mut plain = Vec::new();
    let mut buf = vec![0u8; STREAM_VERIFY_BUF_BYTES];

    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if plain.len().saturating_add(n) > max_bytes {
                    return Err(CasError::Decompression(format!(
                        "decompressed payload exceeds max_decompressed_bytes ({max_bytes} bytes)"
                    )));
                }
                plain.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                if strict_verify && err.kind() != io::ErrorKind::OutOfMemory {
                    return Err(CasError::HashMismatch {
                        expected: expected.to_hex(),
                        actual: format!("corrupt-zstd:{err}"),
                    });
                }
                return Err(CasError::Decompression(err.to_string()));
            }
        }
    }

    if strict_verify {
        verify_plain_digest(expected, &plain)?;
    }

    Ok(plain)
}

pub(crate) fn verify_compressed_file_sync(expected: &ObjectId, path: &Path) -> Result<()> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(not_found_error(expected)),
        Err(err) => return Err(CasError::Io(err)),
    };
    let metadata = file.metadata()?;
    if metadata.len() == 0 {
        return Err(CasError::HashMismatch {
            expected: expected.to_hex(),
            actual: "empty-zstd-file".to_owned(),
        });
    }
    verify_compressed_reader_sync(expected, file)
}

fn verify_compressed_bytes_sync(expected: &ObjectId, compressed: &[u8]) -> Result<()> {
    if compressed.is_empty() {
        return Err(CasError::HashMismatch {
            expected: expected.to_hex(),
            actual: "empty-zstd-payload".to_owned(),
        });
    }
    verify_compressed_reader_sync(expected, io::Cursor::new(compressed))
}

fn verify_compressed_reader_sync<R: Read>(expected: &ObjectId, reader: R) -> Result<()> {
    let mut decoder = zstd::Decoder::new(reader).map_err(|err| {
        if err.kind() == io::ErrorKind::OutOfMemory {
            CasError::Decompression(err.to_string())
        } else {
            CasError::HashMismatch {
                expected: expected.to_hex(),
                actual: format!("corrupt-zstd-header:{err}"),
            }
        }
    })?;

    let domain_prefix = match expected {
        ObjectId::Blob(_) => BLOB_DOMAIN_PREFIX,
        ObjectId::Tree(_) => TREE_DOMAIN_PREFIX,
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain_prefix);

    let mut buf = vec![0u8; STREAM_VERIFY_BUF_BYTES];
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(map_zstd_stream_err(expected, &err)),
        }
    }

    let actual_bytes = *hasher.finalize().as_bytes();
    if &actual_bytes != expected.as_bytes() {
        return Err(CasError::HashMismatch {
            expected: expected.to_hex(),
            actual: hex::encode(actual_bytes),
        });
    }
    Ok(())
}

pub(crate) fn map_zstd_stream_err(expected: &ObjectId, err: &io::Error) -> CasError {
    if err.kind() == io::ErrorKind::OutOfMemory {
        CasError::Decompression(err.to_string())
    } else {
        CasError::HashMismatch {
            expected: expected.to_hex(),
            actual: format!("corrupt-zstd:{err}"),
        }
    }
}
