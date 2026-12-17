//! Shared, trust-tier-isolated host environment layer cache (`EnvLayerCache`) hydrated via `CoW`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CasStore, ChangesetId, DvalinError, EntryKind, FileMode,
    MaterializeRequest, RepoId, Tree, TreeId, WorkspaceId, WorkspaceProvider, validate_segment,
};
use dvalin_workspace::{
    CowBackendPreference, WorkspaceError, clone_dir_cow, make_dir_tree_writable,
    validate_dir_symlink_containment, validate_dir_symlink_containment_with_prefix,
};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use walkdir::WalkDir;

use crate::action_cache::CacheTrustTier;
use crate::dispatcher::is_dangerous_env_key;
use crate::graph::{EnvLayerMode, EnvLayerSpec};
use crate::sandbox::{CancelToken, SandboxCommandSpec, SandboxConfig, SandboxRunner, WorkerError};

const DIGEST_LEN: usize = 32;
const HEX_LEN: usize = 64;
const MAX_TREE_DEPTH: usize = 256;
const ENV_LAYER_META_VERSION: u32 = 1;

static ENV_LAYER_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default maximum disk budget (`16 GiB`) enforced by [`EnvLayerCache`].
pub const DEFAULT_MAX_ENV_LAYER_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Domain separation prefix mixed into deterministic [`EnvLayerKey`] digests.
pub const ENV_LAYER_DOMAIN_PREFIX: &[u8] = b"dvalin:forge:env-layer:v1\0";

/// Structured errors returned by environment layer key computation, installation, and hydration.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EnvLayerError {
    /// Invalid environment layer specification, mount pattern, or key format.
    #[error("invalid environment layer configuration: {0}")]
    InvalidConfig(String),

    /// Filesystem I/O failure managing cached environment layers.
    #[error("env layer I/O error during {operation} on `{path}`: {source}")]
    Io {
        /// Human-readable operation description.
        operation: &'static str,
        /// Filesystem path involved in the failure.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON metadata serialization or deserialization failure.
    #[error("env layer metadata serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Propagated `dvalin-core` CAS or domain error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Propagated `CoW` workspace or symlink validation error.
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),

    /// Sandboxed installation command runner error.
    #[error(transparent)]
    Worker(#[from] WorkerError),

    /// Layer `install_command` failed, timed out, or failed to produce expected mount paths.
    #[error("env layer `{layer}` install failed: {reason}")]
    InstallFailed {
        /// Layer name from `[env_layers.<name>]`.
        layer: String,
        /// Process exit code if available.
        exit_code: Option<i32>,
        /// `true` if terminated due to timeout.
        timed_out: bool,
        /// Failure summary.
        reason: String,
    },

    /// A symlink inside a captured or hydrated mount path points outside the workspace root.
    #[error("env layer `{layer}` rejected escaping symlink `{path}`: {reason}")]
    SymlinkEscape {
        /// Layer name.
        layer: String,
        /// Rejecting symlink path.
        path: String,
        /// Violation detail.
        reason: String,
    },

    /// Single layer exceeds configured `max_env_layer_bytes` disk quota.
    #[error("env layer `{layer}` exceeds disk quota ({layer_bytes} > {max_bytes} bytes)")]
    QuotaExceeded {
        /// Layer name.
        layer: String,
        /// Realized uncompressed size in bytes.
        layer_bytes: u64,
        /// Configured quota ceiling.
        max_bytes: u64,
    },

    /// Blocking background task panicked or failed to join.
    #[error("env layer background task failed: {0}")]
    TaskJoin(String),
}

impl EnvLayerError {
    fn io(operation: &'static str, path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            source,
        }
    }
}

/// Deterministic 32-byte `BLAKE3` digest identifying a cached environment layer build.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvLayerKey([u8; DIGEST_LEN]);

impl EnvLayerKey {
    /// Wraps a raw 32-byte digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    /// Converts this key into a [`BlobId`] representation for [`ActionKey`](crate::action_cache::ActionKey) binding.
    #[must_use]
    pub const fn as_blob_id(&self) -> BlobId {
        BlobId::from_bytes(self.0)
    }

    /// Formats this key as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(HEX_LEN);
        for &byte in &self.0 {
            out.push(char::from(LUT[usize::from(byte >> 4)]));
            out.push(char::from(LUT[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// Parses a 64-character hexadecimal string into an [`EnvLayerKey`].
    ///
    /// # Errors
    ///
    /// Returns [`EnvLayerError::InvalidConfig`] if `hex` is not valid 64-char hex.
    pub fn from_hex(hex: &str) -> Result<Self, EnvLayerError> {
        if hex.len() != HEX_LEN {
            return Err(EnvLayerError::InvalidConfig(format!(
                "invalid env layer key hex length: expected {HEX_LEN}, got {}",
                hex.len()
            )));
        }
        let raw = hex.as_bytes();
        let mut out = [0u8; DIGEST_LEN];
        let (pairs, _) = raw.as_chunks::<2>();
        for (i, pair) in pairs.iter().enumerate() {
            let hi = decode_nibble(pair[0]).ok_or_else(|| {
                EnvLayerError::InvalidConfig(format!("invalid hex digit in env layer key `{hex}`"))
            })?;
            let lo = decode_nibble(pair[1]).ok_or_else(|| {
                EnvLayerError::InvalidConfig(format!("invalid hex digit in env layer key `{hex}`"))
            })?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Computes a deterministic, domain-separated `BLAKE3` key for `spec`, `matched_key_files`,
    /// and the ceiling-filtered `filtered_env` on the current host `(OS, ARCH, ABI)`.
    ///
    /// # Errors
    ///
    /// Returns [`EnvLayerError::InvalidConfig`] if `spec` contains invalid patterns, an empty
    /// name/command/mount list, or lengths exceeding `u32::MAX`.
    pub fn compute(
        spec: &EnvLayerSpec,
        matched_key_files: &[(CanonicalPath, FileMode, BlobId)],
        filtered_env: &BTreeMap<String, String>,
    ) -> Result<Self, EnvLayerError> {
        if spec.name.trim().is_empty() {
            return Err(EnvLayerError::InvalidConfig(
                "env layer name must not be empty".to_owned(),
            ));
        }
        if spec.install_command.is_empty() || spec.install_command[0].trim().is_empty() {
            return Err(EnvLayerError::InvalidConfig(format!(
                "env layer `{}` install_command must not be empty",
                spec.name
            )));
        }
        if spec.mount_paths.is_empty() {
            return Err(EnvLayerError::InvalidConfig(format!(
                "env layer `{}` mount_paths must not be empty",
                spec.name
            )));
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(ENV_LAYER_DOMAIN_PREFIX);
        update_len_prefixed(&mut hasher, spec.name.as_bytes(), "layer_name")?;

        let mut normalized_key_patterns = Vec::with_capacity(spec.key_files.len());
        for raw in &spec.key_files {
            normalized_key_patterns.push(normalize_pattern(&spec.name, raw, "key_files")?);
        }
        normalized_key_patterns.sort_unstable();
        update_u32_len(
            &mut hasher,
            normalized_key_patterns.len(),
            "key_files count",
        )?;
        for pattern in &normalized_key_patterns {
            update_len_prefixed(&mut hasher, pattern.as_bytes(), "key_file_pattern")?;
        }

        let mut sorted_files: Vec<(&CanonicalPath, u8, &[u8; DIGEST_LEN])> = matched_key_files
            .iter()
            .map(|(path, mode, blob)| (path, encode_file_mode(*mode), blob.as_bytes()))
            .collect();
        sorted_files.sort_unstable_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));
        update_u32_len(&mut hasher, sorted_files.len(), "matched_key_files count")?;
        for (path, mode_byte, blob_bytes) in sorted_files {
            update_len_prefixed(&mut hasher, path.as_str().as_bytes(), "matched_key_file")?;
            hasher.update(&[mode_byte]);
            hasher.update(blob_bytes);
        }

        update_u32_len(
            &mut hasher,
            spec.install_command.len(),
            "install_command count",
        )?;
        for arg in &spec.install_command {
            update_len_prefixed(&mut hasher, arg.as_bytes(), "install_command arg")?;
        }

        update_len_prefixed(&mut hasher, std::env::consts::OS.as_bytes(), "host_os")?;
        update_len_prefixed(&mut hasher, std::env::consts::ARCH.as_bytes(), "host_arch")?;
        update_len_prefixed(&mut hasher, host_target_abi().as_bytes(), "host_abi")?;

        update_len_prefixed(
            &mut hasher,
            spec.toolchain_hash.as_bytes(),
            "toolchain_hash",
        )?;

        let mut normalized_mounts = Vec::with_capacity(spec.mount_paths.len());
        for raw in &spec.mount_paths {
            normalized_mounts.push(normalize_mount_pattern(&spec.name, raw)?);
        }
        normalized_mounts.sort_unstable();
        update_u32_len(&mut hasher, normalized_mounts.len(), "mount_paths count")?;
        for mount in &normalized_mounts {
            update_len_prefixed(&mut hasher, mount.as_bytes(), "mount_path")?;
        }

        hasher.update(&[encode_layer_mode(spec.mode)]);

        update_u32_len(&mut hasher, filtered_env.len(), "filtered_env count")?;
        for (k, v) in filtered_env {
            update_len_prefixed(&mut hasher, k.as_bytes(), "env_key")?;
            update_len_prefixed(&mut hasher, v.as_bytes(), "env_value")?;
        }

        Ok(Self(*hasher.finalize().as_bytes()))
    }
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl From<[u8; DIGEST_LEN]> for EnvLayerKey {
    fn from(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for EnvLayerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnvLayerKey({})", self.to_hex())
    }
}

impl fmt::Display for EnvLayerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for EnvLayerKey {
    type Err = EnvLayerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for EnvLayerKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for EnvLayerKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex = String::deserialize(deserializer)?;
        Self::from_hex(&hex).map_err(serde::de::Error::custom)
    }
}

/// Configuration for [`EnvLayerCache`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvLayerCacheConfig {
    /// Root cache directory hosting `<cache_dir>/env-layers/{main,pr,tmp}`.
    pub cache_dir: PathBuf,
    /// Combined maximum byte quota across `main/` and `pr/` layers before LRU eviction runs.
    pub max_env_layer_bytes: u64,
    /// Preferred Copy-on-Write cloning backend for staging and hydrating mount directories.
    pub cow_preference: CowBackendPreference,
}

impl EnvLayerCacheConfig {
    /// Creates an [`EnvLayerCacheConfig`] rooted at `cache_dir` with
    /// [`DEFAULT_MAX_ENV_LAYER_BYTES`] (`16 GiB`) and [`CowBackendPreference::Auto`].
    #[must_use]
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            max_env_layer_bytes: DEFAULT_MAX_ENV_LAYER_BYTES,
            cow_preference: CowBackendPreference::Auto,
        }
    }

    /// Sets the maximum combined disk budget in bytes enforced across cached layers.
    #[must_use]
    pub const fn with_max_env_layer_bytes(mut self, max_env_layer_bytes: u64) -> Self {
        self.max_env_layer_bytes = max_env_layer_bytes;
        self
    }

    /// Sets the preferred Copy-on-Write backend for layer staging and hydration.
    #[must_use]
    pub const fn with_cow_preference(mut self, cow_preference: CowBackendPreference) -> Self {
        self.cow_preference = cow_preference;
        self
    }
}

/// Telemetry returned by [`EnvLayerCache::ensure_and_hydrate`] describing cache hit status,
/// trust tier, hydrated mounts, and size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvLayerHydrationStats {
    /// Layer identifier from `[env_layers.<name>]`.
    pub layer_name: String,
    /// Deterministic [`EnvLayerKey`] computed for this layer.
    pub key: EnvLayerKey,
    /// Cache trust tier that served this hydration (`Main` or `PullRequest`).
    pub served_tier: CacheTrustTier,
    /// `true` if served from an existing cached layer (`false` if built fresh on miss).
    pub cache_hit: bool,
    /// `true` if this call built and published the layer via `install_command`.
    pub built_fresh: bool,
    /// Sorted workspace-relative canonical mount paths hydrated into `job_ws_root`.
    pub hydrated_mounts: Vec<String>,
    /// Total uncompressed byte size of the layer's cached mount directories.
    pub total_bytes: u64,
    /// Elapsed wall-clock duration of lookup/build + `CoW` hydration in milliseconds.
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct EnvLayerMeta {
    version: u32,
    layer_name: String,
    key: EnvLayerKey,
    mode: EnvLayerMode,
    realized_mounts: Vec<String>,
    total_bytes: u64,
    created_at_ms: u64,
    last_accessed_ms: u64,
}

type BuildLockKey = (CacheTrustTier, EnvLayerKey);

struct EnvLayerCacheInner {
    config: EnvLayerCacheConfig,
    main_dir: PathBuf,
    pr_dir: PathBuf,
    tmp_dir: PathBuf,
    cas: Arc<dyn CasStore>,
    workspaces: Arc<dyn WorkspaceProvider>,
    runner: SandboxRunner,
    build_locks: Mutex<HashMap<BuildLockKey, Arc<tokio::sync::Mutex<()>>>>,
    active_leases: Mutex<HashMap<PathBuf, usize>>,
    access_overrides: Mutex<HashMap<PathBuf, u64>>,
    evict_mutex: tokio::sync::Mutex<()>,
    access_clock: AtomicU64,
}

/// Shared, trust-tier-isolated host environment layer cache hydrated via Copy-on-Write clones.
///
/// Cheaply [`Clone`]able handle over shared single-flight build locks, RAII eviction pin leases,
/// and atomic `<cache_dir>/env-layers/{main,pr,tmp}` storage.
#[derive(Clone)]
pub struct EnvLayerCache {
    inner: Arc<EnvLayerCacheInner>,
}

impl fmt::Debug for EnvLayerCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvLayerCache")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl EnvLayerCache {
    /// Initializes an [`EnvLayerCache`] rooted at `<config.cache_dir>/env-layers/`.
    ///
    /// Creates `main/`, `pr/`, and `tmp/` subdirectories if they do not exist.
    ///
    /// # Errors
    ///
    /// Returns [`EnvLayerError::Io`] if directory initialization fails.
    pub fn new(
        config: EnvLayerCacheConfig,
        cas: Arc<dyn CasStore>,
        workspaces: Arc<dyn WorkspaceProvider>,
    ) -> Result<Self, EnvLayerError> {
        let base = config.cache_dir.join("env-layers");
        let main_dir = base.join("main");
        let pr_dir = base.join("pr");
        let tmp_dir = base.join("tmp");

        fs::create_dir_all(&main_dir)
            .map_err(|err| EnvLayerError::io("create main env-layer dir", &main_dir, err))?;
        fs::create_dir_all(&pr_dir)
            .map_err(|err| EnvLayerError::io("create pr env-layer dir", &pr_dir, err))?;
        fs::create_dir_all(&tmp_dir)
            .map_err(|err| EnvLayerError::io("create tmp env-layer dir", &tmp_dir, err))?;

        Ok(Self {
            inner: Arc::new(EnvLayerCacheInner {
                config,
                main_dir,
                pr_dir,
                tmp_dir,
                cas,
                workspaces,
                runner: SandboxRunner::new(),
                build_locks: Mutex::new(HashMap::new()),
                active_leases: Mutex::new(HashMap::new()),
                access_overrides: Mutex::new(HashMap::new()),
                evict_mutex: tokio::sync::Mutex::new(()),
                access_clock: AtomicU64::new(current_epoch_ms()),
            }),
        })
    }

    /// Returns the cache configuration.
    #[must_use]
    pub fn config(&self) -> &EnvLayerCacheConfig {
        &self.inner.config
    }

    /// Replaces the [`SandboxRunner`] used for executing `install_command` on cache misses.
    #[must_use]
    pub fn with_sandbox_runner(self, runner: SandboxRunner) -> Self {
        let mut inner = Arc::try_unwrap(self.inner).unwrap_or_else(|shared| EnvLayerCacheInner {
            config: shared.config.clone(),
            main_dir: shared.main_dir.clone(),
            pr_dir: shared.pr_dir.clone(),
            tmp_dir: shared.tmp_dir.clone(),
            cas: Arc::clone(&shared.cas),
            workspaces: Arc::clone(&shared.workspaces),
            runner: shared.runner.clone(),
            build_locks: Mutex::new(HashMap::new()),
            active_leases: Mutex::new(HashMap::new()),
            access_overrides: Mutex::new(HashMap::new()),
            evict_mutex: tokio::sync::Mutex::new(()),
            access_clock: AtomicU64::new(shared.access_clock.load(Ordering::Relaxed)),
        });
        inner.runner = runner;
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Returns the deterministic sharded directory path for `(key, tier)` under
    /// `<cache_dir>/env-layers/{main,pr}/<ab>/<cd>/<key>`.
    #[must_use]
    pub fn layer_dir_for_tier(&self, key: &EnvLayerKey, tier: CacheTrustTier) -> PathBuf {
        let hex = key.to_hex();
        let tier_dir = match tier {
            CacheTrustTier::Main => &self.inner.main_dir,
            CacheTrustTier::PullRequest => &self.inner.pr_dir,
        };
        tier_dir.join(&hex[..2]).join(&hex[2..4]).join(&hex)
    }

    /// Computes the deterministic [`EnvLayerKey`] for `spec` against `tree_id` and `base_sandbox`.
    ///
    /// # Errors
    ///
    /// Returns [`EnvLayerError::InvalidConfig`] on invalid patterns/env keys, or
    /// [`EnvLayerError::Core`] if reading `tree_id` from CAS fails.
    pub async fn compute_key_for_tree(
        &self,
        spec: &EnvLayerSpec,
        tree_id: TreeId,
        base_sandbox: &SandboxConfig,
    ) -> Result<EnvLayerKey, EnvLayerError> {
        let matched = collect_matched_key_files(spec, tree_id, self.inner.cas.as_ref()).await?;
        let (_sandbox_cfg, filtered_env) = build_install_sandbox_config(spec, base_sandbox)?;
        EnvLayerKey::compute(spec, &matched, &filtered_env)
    }

    /// Returns the sum of `total_bytes` across all cached layers currently stored in `main/` and `pr/`.
    ///
    /// # Errors
    ///
    /// Returns [`EnvLayerError::Io`] or [`EnvLayerError::Serialization`] if scanning layer
    /// metadata fails.
    pub fn total_cached_bytes(&self) -> Result<u64, EnvLayerError> {
        let entries =
            scan_all_cached_layers(&self.inner.main_dir, &self.inner.pr_dir, &HashMap::new())?;
        Ok(entries
            .into_iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.total_bytes)))
    }

    /// Ensures `spec` is cached under `trust_tier` (building once via single-flight locking on
    /// miss) and hydrates all realized mounts into `job_ws_root` via Copy-on-Write clones.
    ///
    /// # Errors
    ///
    /// Returns [`EnvLayerError::InstallFailed`] if `install_command` fails/times out or omits
    /// expected mounts, [`EnvLayerError::SymlinkEscape`] if any symlink violates workspace
    /// containment, [`EnvLayerError::QuotaExceeded`] if the built layer exceeds
    /// `max_env_layer_bytes`, [`EnvLayerError::Worker`] on sandbox/cancellation failures, or
    /// [`EnvLayerError::Workspace`] / [`EnvLayerError::Core`] / [`EnvLayerError::Io`] on storage
    /// errors.
    pub async fn ensure_and_hydrate(
        &self,
        spec: &EnvLayerSpec,
        repo_id: &RepoId,
        tree_id: TreeId,
        trust_tier: CacheTrustTier,
        job_ws_root: &Path,
        base_sandbox: &SandboxConfig,
    ) -> Result<EnvLayerHydrationStats, EnvLayerError> {
        self.ensure_and_hydrate_cancellable(
            spec,
            repo_id,
            tree_id,
            trust_tier,
            job_ws_root,
            base_sandbox,
            None,
            None,
        )
        .await
    }

    /// Same as [`EnvLayerCache::ensure_and_hydrate`], observing optional cooperative cancellation
    /// tokens during single-flight `install_command` execution.
    ///
    /// # Errors
    ///
    /// Propagates the same errors as [`EnvLayerCache::ensure_and_hydrate`], including
    /// [`EnvLayerError::Worker`] with [`WorkerError::Cancelled`] on cancellation.
    #[allow(clippy::too_many_arguments)]
    pub async fn ensure_and_hydrate_cancellable(
        &self,
        spec: &EnvLayerSpec,
        repo_id: &RepoId,
        tree_id: TreeId,
        trust_tier: CacheTrustTier,
        job_ws_root: &Path,
        base_sandbox: &SandboxConfig,
        job_cancel: Option<&CancelToken>,
        pool_cancel: Option<&CancelToken>,
    ) -> Result<EnvLayerHydrationStats, EnvLayerError> {
        let start = Instant::now();
        validate_spec_and_job_root(spec, job_ws_root)?;

        let matched = collect_matched_key_files(spec, tree_id, self.inner.cas.as_ref()).await?;
        let (install_sandbox, filtered_env) = build_install_sandbox_config(spec, base_sandbox)?;
        let key = EnvLayerKey::compute(spec, &matched, &filtered_env)?;

        if let Some((served_tier, meta, lease)) =
            self.try_lookup_and_pin(spec, &key, trust_tier).await?
        {
            return self
                .finish_hydration(
                    spec,
                    key,
                    served_tier,
                    true,
                    false,
                    meta,
                    lease,
                    job_ws_root,
                    start,
                )
                .await;
        }

        let key_lock = self.per_key_build_lock(trust_tier, key);
        let build_guard = key_lock.lock().await;

        if let Some((served_tier, meta, lease)) =
            self.try_lookup_and_pin(spec, &key, trust_tier).await?
        {
            drop(build_guard);
            return self
                .finish_hydration(
                    spec,
                    key,
                    served_tier,
                    true,
                    false,
                    meta,
                    lease,
                    job_ws_root,
                    start,
                )
                .await;
        }

        let (meta, lease) = self
            .build_and_publish_layer(
                spec,
                key,
                repo_id,
                tree_id,
                trust_tier,
                install_sandbox,
                job_cancel,
                pool_cancel,
            )
            .await?;

        self.evict_lru_if_needed().await?;
        drop(build_guard);

        self.finish_hydration(
            spec,
            key,
            trust_tier,
            false,
            true,
            meta,
            lease,
            job_ws_root,
            start,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_hydration(
        &self,
        spec: &EnvLayerSpec,
        key: EnvLayerKey,
        served_tier: CacheTrustTier,
        cache_hit: bool,
        built_fresh: bool,
        meta: EnvLayerMeta,
        lease: LayerLeaseGuard,
        job_ws_root: &Path,
        start: Instant,
    ) -> Result<EnvLayerHydrationStats, EnvLayerError> {
        let layer_dir = self.layer_dir_for_tier(&key, served_tier);
        let ws_root = job_ws_root.to_path_buf();
        let layer_name = spec.name.clone();
        let mode = spec.mode;
        let cow_pref = self.inner.config.cow_preference;
        let meta_clone = meta.clone();

        let hydrated_mounts = run_blocking(move || {
            let _pin = lease;
            hydrate_mounts_into_workspace(
                &layer_dir,
                &layer_name,
                &meta_clone,
                &ws_root,
                mode,
                cow_pref,
            )
        })
        .await?;

        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(EnvLayerHydrationStats {
            layer_name: spec.name.clone(),
            key,
            served_tier,
            cache_hit,
            built_fresh,
            hydrated_mounts,
            total_bytes: meta.total_bytes,
            elapsed_ms,
        })
    }

    fn per_key_build_lock(
        &self,
        tier: CacheTrustTier,
        key: EnvLayerKey,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .inner
            .build_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            guard
                .entry((tier, key))
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn pin_layer_dir(&self, layer_dir: PathBuf) -> LayerLeaseGuard {
        let mut guard = self
            .inner
            .active_leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let count = guard.entry(layer_dir.clone()).or_insert(0);
        *count = count.saturating_add(1);
        drop(guard);
        LayerLeaseGuard {
            inner: Arc::clone(&self.inner),
            layer_dir,
        }
    }

    fn next_monotonic_ms(&self, floor_ms: u64) -> u64 {
        let wall = current_epoch_ms();
        let mut prev = self.inner.access_clock.load(Ordering::Relaxed);
        loop {
            let next = wall
                .max(floor_ms.saturating_add(1))
                .max(prev.saturating_add(1));
            match self.inner.access_clock.compare_exchange_weak(
                prev,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    fn record_access_override(&self, layer_dir: &Path, access_ms: u64) {
        let mut guard = self
            .inner
            .access_overrides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entry(layer_dir.to_path_buf()).or_insert(access_ms);
        if access_ms > *entry {
            *entry = access_ms;
        }
    }

    async fn try_lookup_and_pin(
        &self,
        spec: &EnvLayerSpec,
        key: &EnvLayerKey,
        requested_tier: CacheTrustTier,
    ) -> Result<Option<(CacheTrustTier, EnvLayerMeta, LayerLeaseGuard)>, EnvLayerError> {
        let lookup_tiers: &[CacheTrustTier] = match requested_tier {
            CacheTrustTier::Main => &[CacheTrustTier::Main],
            CacheTrustTier::PullRequest => &[CacheTrustTier::PullRequest, CacheTrustTier::Main],
        };

        for &candidate_tier in lookup_tiers {
            let layer_dir = self.layer_dir_for_tier(key, candidate_tier);
            let lease = self.pin_layer_dir(layer_dir.clone());
            let spec_name = spec.name.clone();
            let spec_mode = spec.mode;
            let expected_key = *key;
            let dir_for_load = layer_dir.clone();

            let loaded = run_blocking(move || {
                load_validated_layer_meta(&dir_for_load, &spec_name, &expected_key, spec_mode)
            })
            .await?;

            let Some(mut meta) = loaded else {
                drop(lease);
                continue;
            };

            let access_ms = self.next_monotonic_ms(meta.last_accessed_ms);
            meta.last_accessed_ms = access_ms;
            self.record_access_override(&layer_dir, access_ms);

            // Never mutate `main/` on disk when serving a read-only fallback for `PullRequest`.
            if candidate_tier == requested_tier {
                let meta_path = layer_dir.join("meta.json");
                let tmp_dir = self.inner.tmp_dir.clone();
                let updated = meta.clone();
                run_blocking(move || {
                    let encoded = serde_json::to_vec_pretty(&updated)?;
                    write_bytes_atomic(&tmp_dir, &meta_path, &encoded)
                })
                .await?;
            }

            return Ok(Some((candidate_tier, meta, lease)));
        }

        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_and_publish_layer(
        &self,
        spec: &EnvLayerSpec,
        key: EnvLayerKey,
        repo_id: &RepoId,
        tree_id: TreeId,
        target_tier: CacheTrustTier,
        install_sandbox: SandboxConfig,
        job_cancel: Option<&CancelToken>,
        pool_cancel: Option<&CancelToken>,
    ) -> Result<(EnvLayerMeta, LayerLeaseGuard), EnvLayerError> {
        let seq = ENV_LAYER_SEQ.fetch_add(1, Ordering::Relaxed);
        let build_ws_id = allocate_env_workspace_id(&spec.name, seq)?;
        let owner = ActorId::parse("forge:env-layer")?;
        let request = MaterializeRequest {
            workspace_id: build_ws_id.clone(),
            repo: repo_id.clone(),
            owner,
            changeset: ChangesetId::hash_canonical(tree_id.as_bytes()),
            root_tree: tree_id,
            sparse_prefixes: Vec::new(),
            destination_hint: None,
        };

        let handle = match self
            .inner
            .workspaces
            .materialize(request, self.inner.cas.as_ref())
            .await
        {
            Ok(handle) => handle,
            Err(err) => {
                let _ = self.inner.workspaces.destroy(&build_ws_id).await;
                return Err(EnvLayerError::Core(err));
            }
        };

        let build_ws_root = PathBuf::from(&handle.root_path);
        let stage_res = self
            .run_install_and_stage(
                spec,
                key,
                &build_ws_root,
                install_sandbox,
                job_cancel,
                pool_cancel,
            )
            .await;

        cleanup_build_workspace(&self.inner.workspaces, &build_ws_id, &build_ws_root).await;

        let (stage_dir, mut stage_cleanup, meta) = stage_res?;
        let final_dir = self.layer_dir_for_tier(&key, target_tier);
        let lease = self.pin_layer_dir(final_dir.clone());
        let tmp_dir = self.inner.tmp_dir.clone();
        let spec_name = spec.name.clone();
        let spec_mode = spec.mode;

        let published_meta = run_blocking(move || {
            publish_staged_layer(
                &stage_dir, &final_dir, &tmp_dir, &spec_name, &key, spec_mode, meta,
            )
        })
        .await;

        match published_meta {
            Ok(final_meta) => {
                stage_cleanup.disarm();
                self.record_access_override(
                    &self.layer_dir_for_tier(&key, target_tier),
                    final_meta.last_accessed_ms,
                );
                Ok((final_meta, lease))
            }
            Err(err) => {
                drop(lease);
                drop(stage_cleanup);
                Err(err)
            }
        }
    }

    async fn run_install_and_stage(
        &self,
        spec: &EnvLayerSpec,
        key: EnvLayerKey,
        build_ws_root: &Path,
        install_sandbox: SandboxConfig,
        job_cancel: Option<&CancelToken>,
        pool_cancel: Option<&CancelToken>,
    ) -> Result<(PathBuf, StageDirCleanup, EnvLayerMeta), EnvLayerError> {
        let cmd_spec =
            SandboxCommandSpec::from_argv(&spec.install_command, build_ws_root, install_sandbox)?;
        let output = self
            .inner
            .runner
            .run_with_cancellations(&cmd_spec, job_cancel, pool_cancel)
            .await?;

        if output.cancelled {
            return Err(EnvLayerError::Worker(WorkerError::Cancelled(format!(
                "env layer `{}` install_command cancelled",
                spec.name
            ))));
        }
        if output.timed_out {
            return Err(EnvLayerError::InstallFailed {
                layer: spec.name.clone(),
                exit_code: output.exit_code,
                timed_out: true,
                reason: format!("install_command timed out after {} ms", output.duration_ms),
            });
        }
        if output.exit_code != Some(0) {
            let stderr_preview = summarize_stderr(&output.stderr);
            let code_desc = output
                .exit_code
                .map_or_else(|| "signal".to_owned(), |c| c.to_string());
            let reason = if stderr_preview.is_empty() {
                format!("install_command exited with status {code_desc}")
            } else {
                format!("install_command exited with status {code_desc}: {stderr_preview}")
            };
            return Err(EnvLayerError::InstallFailed {
                layer: spec.name.clone(),
                exit_code: output.exit_code,
                timed_out: false,
                reason,
            });
        }

        let stage_seq = ENV_LAYER_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = self
            .inner
            .tmp_dir
            .join(format!("stage-{}-{stage_seq}", std::process::id()));
        let ws_root = build_ws_root.to_path_buf();
        let spec_clone = spec.clone();
        let cow_pref = self.inner.config.cow_preference;
        let max_bytes = self.inner.config.max_env_layer_bytes;
        let now_ms = self.next_monotonic_ms(0);
        let stage_dir_clone = stage_dir.clone();

        let stage_res = run_blocking(move || {
            stage_realized_mounts(
                &ws_root,
                &stage_dir_clone,
                &spec_clone,
                key,
                cow_pref,
                max_bytes,
                now_ms,
            )
        })
        .await;

        let cleanup = StageDirCleanup::new(stage_dir.clone());
        match stage_res {
            Ok(meta) => Ok((stage_dir, cleanup, meta)),
            Err(err) => {
                drop(cleanup);
                Err(err)
            }
        }
    }

    async fn evict_lru_if_needed(&self) -> Result<(), EnvLayerError> {
        let _evict_guard = self.inner.evict_mutex.lock().await;
        let max_bytes = self.inner.config.max_env_layer_bytes;
        let main_dir = self.inner.main_dir.clone();
        let pr_dir = self.inner.pr_dir.clone();
        let tmp_dir = self.inner.tmp_dir.clone();
        let inner = Arc::clone(&self.inner);

        run_blocking(move || {
            let overrides = inner
                .access_overrides
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let mut entries = scan_all_cached_layers(&main_dir, &pr_dir, &overrides)?;
            let mut total: u64 = entries
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.total_bytes));
            if total <= max_bytes {
                return Ok(());
            }

            entries.sort_by(|a, b| {
                a.last_accessed_ms
                    .cmp(&b.last_accessed_ms)
                    .then_with(|| a.dir.cmp(&b.dir))
            });

            for victim in entries {
                if total <= max_bytes {
                    break;
                }
                let seq = ENV_LAYER_SEQ.fetch_add(1, Ordering::Relaxed);
                let evict_tmp = tmp_dir.join(format!("evict-{}-{seq}", std::process::id()));

                let moved = {
                    let leases = inner
                        .active_leases
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if leases.get(&victim.dir).copied().unwrap_or(0) > 0 {
                        false
                    } else {
                        match fs::rename(&victim.dir, &evict_tmp) {
                            Ok(()) => true,
                            Err(err) if err.kind() == ErrorKind::NotFound => false,
                            Err(err) => {
                                return Err(EnvLayerError::io(
                                    "move evicted env layer to tmp",
                                    &victim.dir,
                                    err,
                                ));
                            }
                        }
                    }
                };

                if moved {
                    total = total.saturating_sub(victim.total_bytes);
                    {
                        let mut ovr = inner
                            .access_overrides
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        ovr.remove(&victim.dir);
                    }
                    make_dir_tree_writable(&evict_tmp)?;
                    fs::remove_dir_all(&evict_tmp).map_err(|err| {
                        EnvLayerError::io("remove evicted env layer", &evict_tmp, err)
                    })?;
                    prune_empty_shard_parents(&victim.dir);
                }
            }

            Ok(())
        })
        .await
    }
}

struct LayerLeaseGuard {
    inner: Arc<EnvLayerCacheInner>,
    layer_dir: PathBuf,
}

impl Drop for LayerLeaseGuard {
    fn drop(&mut self) {
        let mut guard = self
            .inner
            .active_leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = guard.get_mut(&self.layer_dir) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.layer_dir);
            }
        }
    }
}

struct StageDirCleanup {
    dir: PathBuf,
    armed: bool,
}

impl StageDirCleanup {
    const fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StageDirCleanup {
    fn drop(&mut self) {
        if self.armed && self.dir.exists() {
            let _ = make_dir_tree_writable(&self.dir);
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

struct CachedLayerRecord {
    dir: PathBuf,
    total_bytes: u64,
    last_accessed_ms: u64,
}

fn scan_all_cached_layers(
    main_dir: &Path,
    pr_dir: &Path,
    access_overrides: &HashMap<PathBuf, u64>,
) -> Result<Vec<CachedLayerRecord>, EnvLayerError> {
    let mut records = Vec::new();
    for tier_root in [main_dir, pr_dir] {
        collect_tier_layers(tier_root, access_overrides, &mut records)?;
    }
    Ok(records)
}

fn collect_tier_layers(
    tier_root: &Path,
    access_overrides: &HashMap<PathBuf, u64>,
    records: &mut Vec<CachedLayerRecord>,
) -> Result<(), EnvLayerError> {
    let ab_entries = match fs::read_dir(tier_root) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(EnvLayerError::io(
                "scan env layer tier root",
                tier_root,
                err,
            ));
        }
    };

    for ab_res in ab_entries {
        let ab = ab_res.map_err(|err| EnvLayerError::io("read ab shard", tier_root, err))?;
        let Ok(ab_ft) = ab.file_type() else {
            continue;
        };
        if !ab_ft.is_dir() {
            continue;
        }
        let cd_entries = fs::read_dir(ab.path())
            .map_err(|err| EnvLayerError::io("scan cd shard", ab.path(), err))?;
        for cd_res in cd_entries {
            let cd = cd_res.map_err(|err| EnvLayerError::io("read cd shard", ab.path(), err))?;
            let Ok(cd_ft) = cd.file_type() else {
                continue;
            };
            if !cd_ft.is_dir() {
                continue;
            }
            let key_entries = fs::read_dir(cd.path())
                .map_err(|err| EnvLayerError::io("scan key shard", cd.path(), err))?;
            for key_res in key_entries {
                let key_entry =
                    key_res.map_err(|err| EnvLayerError::io("read key entry", cd.path(), err))?;
                let Ok(key_ft) = key_entry.file_type() else {
                    continue;
                };
                if !key_ft.is_dir() {
                    continue;
                }
                let layer_dir = key_entry.path();
                let meta_path = layer_dir.join("meta.json");
                let raw = match fs::read(&meta_path) {
                    Ok(bytes) => bytes,
                    Err(err) if err.kind() == ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(EnvLayerError::io("read env layer meta", &meta_path, err));
                    }
                };
                let meta: EnvLayerMeta = serde_json::from_slice(&raw)?;
                let last_accessed_ms = access_overrides
                    .get(&layer_dir)
                    .copied()
                    .unwrap_or(meta.last_accessed_ms)
                    .max(meta.last_accessed_ms);
                records.push(CachedLayerRecord {
                    dir: layer_dir,
                    total_bytes: meta.total_bytes,
                    last_accessed_ms,
                });
            }
        }
    }
    Ok(())
}

fn prune_empty_shard_parents(layer_dir: &Path) {
    if let Some(cd_dir) = layer_dir.parent() {
        let _ = fs::remove_dir(cd_dir);
        if let Some(ab_dir) = cd_dir.parent() {
            let _ = fs::remove_dir(ab_dir);
        }
    }
}

/// Builds the sanitized `SandboxConfig` and resolved environment map used for `install_command`
/// execution and [`EnvLayerKey`] hashing.
///
/// Intersects `spec.env_allowlist` with `base.env_ceiling_allowlist` (or `base.env_allowlist` if no
/// explicit ceiling is set) and unconditionally strips any variable matching
/// [`is_dangerous_env_key`].
pub(crate) fn build_install_sandbox_config(
    spec: &EnvLayerSpec,
    base: &SandboxConfig,
) -> Result<(SandboxConfig, BTreeMap<String, String>), EnvLayerError> {
    let ceiling: &[String] = base
        .env_ceiling_allowlist
        .as_deref()
        .unwrap_or(&base.env_allowlist);
    let ceiling_set: BTreeSet<&str> = ceiling
        .iter()
        .map(String::as_str)
        .filter(|key| !is_dangerous_env_key(key))
        .collect();

    let mut allowlist = Vec::with_capacity(spec.env_allowlist.len().min(ceiling.len()));
    let mut seen = BTreeSet::new();
    for key in &spec.env_allowlist {
        validate_env_key_str(key)?;
        if !is_dangerous_env_key(key)
            && ceiling_set.contains(key.as_str())
            && seen.insert(key.as_str())
        {
            allowlist.push(key.clone());
        }
    }

    let mut extra_env = BTreeMap::new();
    for (k, v) in &base.extra_env {
        validate_env_key_str(k)?;
        if !is_dangerous_env_key(k) {
            extra_env.insert(k.clone(), v.clone());
        }
    }

    let mut filtered_env = BTreeMap::new();
    for key in &allowlist {
        if let Some(val) = std::env::var_os(key) {
            filtered_env.insert(key.clone(), val.to_string_lossy().into_owned());
        }
    }
    for (k, v) in &extra_env {
        filtered_env.insert(k.clone(), v.clone());
    }

    let timeout = spec
        .timeout_secs
        .map_or(base.timeout, std::time::Duration::from_secs);

    let sandbox_cfg = SandboxConfig {
        timeout,
        env_allowlist: allowlist,
        extra_env,
        max_memory_bytes: base.max_memory_bytes,
        cpu_quota_percent: base.cpu_quota_percent,
        isolation: base.isolation,
        require_isolation: base.require_isolation,
        env_ceiling_allowlist: base.env_ceiling_allowlist.clone(),
    };

    Ok((sandbox_cfg, filtered_env))
}

fn validate_env_key_str(key: &str) -> Result<(), EnvLayerError> {
    if key.is_empty() || key.contains('=') || key.contains('\0') {
        return Err(EnvLayerError::InvalidConfig(format!(
            "invalid environment variable key `{key}`"
        )));
    }
    Ok(())
}

fn validate_spec_and_job_root(
    spec: &EnvLayerSpec,
    job_ws_root: &Path,
) -> Result<(), EnvLayerError> {
    if spec.name.trim().is_empty() {
        return Err(EnvLayerError::InvalidConfig(
            "env layer name must not be empty".to_owned(),
        ));
    }
    if spec.install_command.is_empty() || spec.install_command[0].trim().is_empty() {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{}` install_command must not be empty",
            spec.name
        )));
    }
    if spec.mount_paths.is_empty() {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{}` mount_paths must not be empty",
            spec.name
        )));
    }
    for mount in &spec.mount_paths {
        let _ = normalize_mount_pattern(&spec.name, mount)?;
    }
    let meta = fs::metadata(job_ws_root)
        .map_err(|err| EnvLayerError::io("stat job workspace root", job_ws_root, err))?;
    if !meta.is_dir() {
        return Err(EnvLayerError::InvalidConfig(format!(
            "job workspace root `{}` is not a directory",
            job_ws_root.display()
        )));
    }
    Ok(())
}

struct TreeTraversalFrame {
    tree_id: TreeId,
    parent_rel: Option<CanonicalPath>,
    ancestors: Vec<TreeId>,
}

async fn collect_matched_key_files(
    spec: &EnvLayerSpec,
    root_tree: TreeId,
    cas: &dyn CasStore,
) -> Result<Vec<(CanonicalPath, FileMode, BlobId)>, EnvLayerError> {
    let glob_set = spec
        .compile_key_files_matcher()
        .map_err(|err| EnvLayerError::InvalidConfig(err.to_string()))?;

    let mut results = Vec::new();
    let mut stack = vec![TreeTraversalFrame {
        tree_id: root_tree,
        parent_rel: None,
        ancestors: vec![root_tree],
    }];

    while let Some(frame) = stack.pop() {
        let tree: Tree = cas.get_tree(&frame.tree_id).await?;
        for entry in tree.entries() {
            validate_segment(&entry.name)?;
            validate_entry_mode(entry)?;
            let rel_path = match &frame.parent_rel {
                Some(parent) => parent.join_segment(&entry.name)?,
                None => CanonicalPath::parse(&entry.name)?,
            };

            match entry.kind {
                EntryKind::Tree { id } => {
                    if frame.ancestors.len() >= MAX_TREE_DEPTH {
                        return Err(DvalinError::InvalidTree(format!(
                            "tree depth exceeds {MAX_TREE_DEPTH} at `{rel_path}`"
                        ))
                        .into());
                    }
                    if frame.ancestors.contains(&id) {
                        return Err(DvalinError::InvalidTree(format!(
                            "cycle detected in tree at `{rel_path}` ({id})"
                        ))
                        .into());
                    }
                    let mut child_ancestors = Vec::with_capacity(frame.ancestors.len() + 1);
                    child_ancestors.extend_from_slice(&frame.ancestors);
                    child_ancestors.push(id);
                    stack.push(TreeTraversalFrame {
                        tree_id: id,
                        parent_rel: Some(rel_path),
                        ancestors: child_ancestors,
                    });
                }
                EntryKind::Blob { id, .. } => {
                    if glob_set.is_match(rel_path.as_str()) {
                        results.push((rel_path, entry.mode, id));
                    }
                }
                EntryKind::Symlink { target } => {
                    if glob_set.is_match(rel_path.as_str()) {
                        results.push((rel_path, entry.mode, target));
                    }
                }
            }
        }
    }

    results.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    Ok(results)
}

fn validate_entry_mode(entry: &dvalin_core::TreeEntry) -> Result<(), EnvLayerError> {
    let valid = match entry.kind {
        EntryKind::Blob { .. } => matches!(entry.mode, FileMode::Regular | FileMode::Executable),
        EntryKind::Tree { .. } => matches!(entry.mode, FileMode::Directory),
        EntryKind::Symlink { .. } => matches!(entry.mode, FileMode::Symlink),
    };
    if !valid {
        return Err(DvalinError::InvalidTree(format!(
            "entry `{}` has incompatible mode {:?} for kind {:?}",
            entry.name, entry.mode, entry.kind
        ))
        .into());
    }
    Ok(())
}

async fn cleanup_build_workspace(
    workspaces: &Arc<dyn WorkspaceProvider>,
    build_ws_id: &WorkspaceId,
    build_ws_root: &Path,
) {
    let ws_root = build_ws_root.to_path_buf();
    let _ = run_blocking(move || {
        let _ = make_dir_tree_writable(&ws_root);
        Ok(())
    })
    .await;
    if let Err(err) = workspaces.destroy(build_ws_id).await {
        tracing::warn!(
            workspace_id = %build_ws_id,
            error = %err,
            "failed to destroy temporary env-layer build workspace"
        );
    }
}

fn stage_realized_mounts(
    build_ws_root: &Path,
    stage_dir: &Path,
    spec: &EnvLayerSpec,
    key: EnvLayerKey,
    cow_pref: CowBackendPreference,
    max_bytes: u64,
    now_ms: u64,
) -> Result<EnvLayerMeta, EnvLayerError> {
    let realized_mounts = resolve_realized_mount_paths(build_ws_root, spec)?;
    for mount_rel in &realized_mounts {
        let mount_abs = build_ws_root.join(mount_rel.as_str());
        validate_dir_symlink_containment(&mount_abs, build_ws_root)
            .map_err(|err| map_workspace_symlink_err(&spec.name, err))?;
    }

    let mounts_root = stage_dir.join("mounts");
    fs::create_dir_all(&mounts_root).map_err(|err| {
        EnvLayerError::io("create env layer staging mounts dir", &mounts_root, err)
    })?;

    let mut total_bytes = 0u64;
    let mut realized_strings = Vec::with_capacity(realized_mounts.len());

    for (idx, mount_rel) in realized_mounts.iter().enumerate() {
        let src_dir = build_ws_root.join(mount_rel.as_str());
        let dst_dir = mounts_root.join(idx.to_string());
        clone_dir_cow(&src_dir, &dst_dir, cow_pref)?;
        let mount_bytes = finalize_staged_mount_dir(&dst_dir)?;
        total_bytes = total_bytes.saturating_add(mount_bytes);
        if total_bytes > max_bytes {
            return Err(EnvLayerError::QuotaExceeded {
                layer: spec.name.clone(),
                layer_bytes: total_bytes,
                max_bytes,
            });
        }
        realized_strings.push(mount_rel.to_string());
    }

    let meta = EnvLayerMeta {
        version: ENV_LAYER_META_VERSION,
        layer_name: spec.name.clone(),
        key,
        mode: spec.mode,
        realized_mounts: realized_strings,
        total_bytes,
        created_at_ms: now_ms,
        last_accessed_ms: now_ms,
    };

    let meta_path = stage_dir.join("meta.json");
    let encoded = serde_json::to_vec_pretty(&meta)?;
    fs::write(&meta_path, encoded)
        .map_err(|err| EnvLayerError::io("write staged env layer meta", &meta_path, err))?;

    Ok(meta)
}

fn resolve_realized_mount_paths(
    build_ws_root: &Path,
    spec: &EnvLayerSpec,
) -> Result<Vec<CanonicalPath>, EnvLayerError> {
    let mut exact_mounts = Vec::new();
    let mut glob_builder = GlobSetBuilder::new();
    let mut has_globs = false;

    for raw_pattern in &spec.mount_paths {
        let norm = normalize_mount_pattern(&spec.name, raw_pattern)?;
        if has_glob_meta(&norm) {
            has_globs = true;
            let glob = GlobBuilder::new(&norm)
                .literal_separator(true)
                .build()
                .map_err(|err| {
                    EnvLayerError::InvalidConfig(format!(
                        "invalid mount_path glob `{raw_pattern}` in env layer `{}`: {err}",
                        spec.name
                    ))
                })?;
            glob_builder.add(glob);
        } else {
            exact_mounts.push(CanonicalPath::parse(&norm)?);
        }
    }

    let mut realized = BTreeSet::new();
    for exact in &exact_mounts {
        verify_exact_mount_dir(build_ws_root, &spec.name, exact)?;
        realized.insert(exact.clone());
    }

    if has_globs {
        let glob_set = glob_builder.build().map_err(|err| {
            EnvLayerError::InvalidConfig(format!(
                "failed building mount_paths glob set for env layer `{}`: {err}",
                spec.name
            ))
        })?;
        collect_glob_mount_dirs(build_ws_root, &spec.name, &glob_set, &mut realized)?;
    }

    if realized.is_empty() {
        return Err(EnvLayerError::InstallFailed {
            layer: spec.name.clone(),
            exit_code: Some(0),
            timed_out: false,
            reason: "install_command did not produce any matching mount directories".to_owned(),
        });
    }

    let realized_vec: Vec<CanonicalPath> = realized.into_iter().collect();
    for pair in realized_vec.windows(2) {
        if pair[1].starts_with_prefix(&pair[0]) {
            return Err(EnvLayerError::InvalidConfig(format!(
                "env layer `{}` resolved overlapping mount paths `{}` and `{}`",
                spec.name, pair[0], pair[1]
            )));
        }
    }

    Ok(realized_vec)
}

fn verify_exact_mount_dir(
    ws_root: &Path,
    layer_name: &str,
    rel: &CanonicalPath,
) -> Result<(), EnvLayerError> {
    let mut curr = ws_root.to_path_buf();
    let segments: Vec<&str> = rel.segments().collect();
    for (idx, seg) in segments.iter().enumerate() {
        curr.push(seg);
        let meta = match fs::symlink_metadata(&curr) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(EnvLayerError::InstallFailed {
                    layer: layer_name.to_owned(),
                    exit_code: Some(0),
                    timed_out: false,
                    reason: format!(
                        "expected mount path `{rel}` was not produced by install_command"
                    ),
                });
            }
            Err(err) => return Err(EnvLayerError::io("stat realized mount path", &curr, err)),
        };

        if meta.file_type().is_symlink() {
            return Err(EnvLayerError::SymlinkEscape {
                layer: layer_name.to_owned(),
                path: rel.to_string(),
                reason: format!("mount path component `{}` is a symlink", curr.display()),
            });
        }
        if !meta.is_dir() {
            let role = if idx + 1 == segments.len() {
                "mount path"
            } else {
                "mount parent"
            };
            return Err(EnvLayerError::InstallFailed {
                layer: layer_name.to_owned(),
                exit_code: Some(0),
                timed_out: false,
                reason: format!("{role} `{rel}` exists but is not a directory"),
            });
        }
    }
    Ok(())
}

fn collect_glob_mount_dirs(
    ws_root: &Path,
    layer_name: &str,
    glob_set: &GlobSet,
    realized: &mut BTreeSet<CanonicalPath>,
) -> Result<(), EnvLayerError> {
    let mut it = WalkDir::new(ws_root)
        .follow_links(false)
        .min_depth(1)
        .into_iter();
    while let Some(entry_res) = it.next() {
        let entry = entry_res.map_err(|err| {
            let path = err.path().unwrap_or(ws_root).to_path_buf();
            EnvLayerError::io("walk workspace for mount_paths globs", path, err.into())
        })?;
        let ft = entry.file_type();
        if !ft.is_dir() && !ft.is_symlink() {
            continue;
        }
        let Ok(rel_canonical) = entry_rel_canonical(ws_root, entry.path()) else {
            continue;
        };
        if glob_set.is_match(rel_canonical.as_str()) {
            if ft.is_symlink() {
                return Err(EnvLayerError::SymlinkEscape {
                    layer: layer_name.to_owned(),
                    path: rel_canonical.to_string(),
                    reason: "matched mount directory is a symlink".to_owned(),
                });
            }
            realized.insert(rel_canonical);
            it.skip_current_dir();
            continue;
        }
        if realized.contains(&rel_canonical) {
            it.skip_current_dir();
        }
    }
    Ok(())
}

fn finalize_staged_mount_dir(mount_dir: &Path) -> Result<u64, EnvLayerError> {
    let mut total_bytes = 0u64;
    let mut dirs = Vec::new();
    for entry_res in WalkDir::new(mount_dir).follow_links(false) {
        let entry = entry_res.map_err(|err| {
            let path = err.path().unwrap_or(mount_dir).to_path_buf();
            EnvLayerError::io("walk staged mount directory", path, err.into())
        })?;
        let ft = entry.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(entry.path())
                .map_err(|err| EnvLayerError::io("read staged symlink", entry.path(), err))?;
            let len = u64::try_from(target.as_os_str().len()).unwrap_or(u64::MAX);
            total_bytes = total_bytes.saturating_add(len);
        } else if ft.is_file() {
            let meta = fs::symlink_metadata(entry.path())
                .map_err(|err| EnvLayerError::io("stat staged file", entry.path(), err))?;
            total_bytes = total_bytes.saturating_add(meta.len());
            set_file_readonly(entry.path(), &meta)?;
        } else if ft.is_dir() {
            dirs.push(entry.path().to_path_buf());
        }
    }
    for dir in dirs {
        ensure_dir_mode_0755(&dir)?;
    }
    Ok(total_bytes)
}

fn publish_staged_layer(
    stage_dir: &Path,
    final_dir: &Path,
    tmp_dir: &Path,
    spec_name: &str,
    expected_key: &EnvLayerKey,
    expected_mode: EnvLayerMode,
    meta: EnvLayerMeta,
) -> Result<EnvLayerMeta, EnvLayerError> {
    if let Some(parent) = final_dir.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| EnvLayerError::io("create env layer shard dir", parent, err))?;
    }

    match fs::rename(stage_dir, final_dir) {
        Ok(()) => Ok(meta),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty
            ) || final_dir.join("meta.json").is_file() =>
        {
            if let Some(existing) =
                load_validated_layer_meta(final_dir, spec_name, expected_key, expected_mode)?
            {
                return Ok(existing);
            }
            let seq = ENV_LAYER_SEQ.fetch_add(1, Ordering::Relaxed);
            let trash_dir = tmp_dir.join(format!("stale-{}-{seq}", std::process::id()));
            if fs::rename(final_dir, &trash_dir).is_ok() {
                let _ = make_dir_tree_writable(&trash_dir);
                let _ = fs::remove_dir_all(&trash_dir);
            }
            fs::rename(stage_dir, final_dir).map_err(|rename_err| {
                EnvLayerError::io("publish env layer", final_dir, rename_err)
            })?;
            Ok(meta)
        }
        Err(err) => Err(EnvLayerError::io("publish env layer", final_dir, err)),
    }
}

fn load_validated_layer_meta(
    layer_dir: &Path,
    expected_name: &str,
    expected_key: &EnvLayerKey,
    expected_mode: EnvLayerMode,
) -> Result<Option<EnvLayerMeta>, EnvLayerError> {
    let meta_path = layer_dir.join("meta.json");
    let raw = match fs::read(&meta_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(EnvLayerError::io("read env layer meta", &meta_path, err)),
    };
    let meta: EnvLayerMeta = match serde_json::from_slice(&raw) {
        Ok(parsed) => parsed,
        Err(_) => return Ok(None),
    };

    if meta.version != ENV_LAYER_META_VERSION
        || meta.layer_name != expected_name
        || &meta.key != expected_key
        || meta.mode != expected_mode
        || meta.realized_mounts.is_empty()
    {
        return Ok(None);
    }

    for (idx, mount_str) in meta.realized_mounts.iter().enumerate() {
        if CanonicalPath::parse(mount_str).is_err() {
            return Ok(None);
        }
        let mount_dir = layer_dir.join("mounts").join(idx.to_string());
        let Ok(st) = fs::symlink_metadata(&mount_dir) else {
            return Ok(None);
        };
        if st.file_type().is_symlink() || !st.is_dir() {
            return Ok(None);
        }
    }

    Ok(Some(meta))
}

fn hydrate_mounts_into_workspace(
    layer_dir: &Path,
    layer_name: &str,
    meta: &EnvLayerMeta,
    job_ws_root: &Path,
    mode: EnvLayerMode,
    cow_pref: CowBackendPreference,
) -> Result<Vec<String>, EnvLayerError> {
    let mut cloned_destinations = Vec::with_capacity(meta.realized_mounts.len());

    let res = (|| -> Result<Vec<String>, EnvLayerError> {
        let mut hydrated_paths = Vec::with_capacity(meta.realized_mounts.len());

        for (idx, mount_str) in meta.realized_mounts.iter().enumerate() {
            let mount_rel = CanonicalPath::parse(mount_str)?;
            ensure_safe_mount_parents(job_ws_root, layer_name, &mount_rel)?;

            let dst_mount_dir = job_ws_root.join(mount_rel.as_str());
            if let Ok(dst_meta) = fs::symlink_metadata(&dst_mount_dir)
                && dst_meta.file_type().is_symlink()
            {
                return Err(EnvLayerError::SymlinkEscape {
                    layer: layer_name.to_owned(),
                    path: mount_rel.to_string(),
                    reason: "destination mount path is a symlink".to_owned(),
                });
            }

            let cached_mount_dir = layer_dir.join("mounts").join(idx.to_string());
            validate_dir_symlink_containment_with_prefix(
                &cached_mount_dir,
                job_ws_root,
                Some(&mount_rel),
            )
            .map_err(|err| map_workspace_symlink_err(layer_name, err))?;

            clone_dir_cow(&cached_mount_dir, &dst_mount_dir, cow_pref)?;
            cloned_destinations.push(dst_mount_dir.clone());

            match mode {
                EnvLayerMode::Cow => make_dir_tree_writable(&dst_mount_dir)?,
                EnvLayerMode::ReadOnly => make_dir_tree_readonly(&dst_mount_dir)?,
            }

            hydrated_paths.push(mount_rel.to_string());
        }

        for mount_str in &hydrated_paths {
            let dst_mount_dir = job_ws_root.join(mount_str);
            validate_dir_symlink_containment(&dst_mount_dir, job_ws_root)
                .map_err(|err| map_workspace_symlink_err(layer_name, err))?;
        }

        Ok(hydrated_paths)
    })();

    if res.is_err() {
        for dst in cloned_destinations {
            let _ = make_dir_tree_writable(&dst);
            let _ = fs::remove_dir_all(&dst);
        }
    }

    res
}

fn ensure_safe_mount_parents(
    job_ws_root: &Path,
    layer_name: &str,
    mount_rel: &CanonicalPath,
) -> Result<(), EnvLayerError> {
    let Some(parent_rel) = mount_rel.parent() else {
        return Ok(());
    };
    let mut curr = job_ws_root.to_path_buf();
    for seg in parent_rel.segments() {
        curr.push(seg);
        match fs::symlink_metadata(&curr) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(EnvLayerError::SymlinkEscape {
                        layer: layer_name.to_owned(),
                        path: mount_rel.to_string(),
                        reason: format!(
                            "cannot hydrate mount through symlink parent `{}`",
                            curr.display()
                        ),
                    });
                }
                if !meta.is_dir() {
                    return Err(EnvLayerError::Io {
                        operation: "prepare mount parent dir",
                        path: curr,
                        source: std::io::Error::new(
                            ErrorKind::AlreadyExists,
                            "non-directory file blocks mount parent path",
                        ),
                    });
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir(&curr).map_err(|create_err| {
                    EnvLayerError::io("create mount parent", &curr, create_err)
                })?;
            }
            Err(err) => return Err(EnvLayerError::io("stat mount parent", &curr, err)),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_file_readonly(path: &Path, meta: &fs::Metadata) -> Result<(), EnvLayerError> {
    use std::os::unix::fs::PermissionsExt;

    let current = meta.permissions().mode();
    let target = current & !0o222;
    if current != target {
        fs::set_permissions(path, fs::Permissions::from_mode(target))
            .map_err(|err| EnvLayerError::io("set cached file read-only", path, err))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_file_readonly(path: &Path, meta: &fs::Metadata) -> Result<(), EnvLayerError> {
    let mut perms = meta.permissions();
    if !perms.readonly() {
        perms.set_readonly(true);
        fs::set_permissions(path, perms)
            .map_err(|err| EnvLayerError::io("set cached file read-only", path, err))?;
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_dir_mode_0755(dir: &Path) -> Result<(), EnvLayerError> {
    use std::os::unix::fs::PermissionsExt;

    let meta =
        fs::symlink_metadata(dir).map_err(|err| EnvLayerError::io("stat staged dir", dir, err))?;
    let current = meta.permissions().mode();
    if current & 0o777 != 0o755 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
            .map_err(|err| EnvLayerError::io("set staged dir permissions", dir, err))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_dir_mode_0755(_dir: &Path) -> Result<(), EnvLayerError> {
    Ok(())
}

#[cfg(unix)]
fn make_dir_tree_readonly(root: &Path) -> Result<(), EnvLayerError> {
    use std::os::unix::fs::PermissionsExt;

    let mut dirs_post_order = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let dir_meta = fs::symlink_metadata(&dir)
            .map_err(|err| EnvLayerError::io("stat hydrated dir", &dir, err))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            continue;
        }
        for entry_res in
            fs::read_dir(&dir).map_err(|err| EnvLayerError::io("read hydrated dir", &dir, err))?
        {
            let entry =
                entry_res.map_err(|err| EnvLayerError::io("read hydrated entry", &dir, err))?;
            let ft = entry
                .file_type()
                .map_err(|err| EnvLayerError::io("stat hydrated entry", entry.path(), err))?;
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let meta = fs::symlink_metadata(&path)
                    .map_err(|err| EnvLayerError::io("stat hydrated file", &path, err))?;
                set_file_readonly(&path, &meta)?;
            }
        }
        dirs_post_order.push(dir);
    }

    for dir in dirs_post_order.into_iter().rev() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555))
            .map_err(|err| EnvLayerError::io("set hydrated dir read-only", &dir, err))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_dir_tree_readonly(root: &Path) -> Result<(), EnvLayerError> {
    for entry_res in WalkDir::new(root).follow_links(false) {
        let entry = entry_res.map_err(|err| {
            let path = err.path().unwrap_or(root).to_path_buf();
            EnvLayerError::io("walk hydrated dir", path, err.into())
        })?;
        if entry.file_type().is_file() {
            let meta = fs::symlink_metadata(entry.path())
                .map_err(|err| EnvLayerError::io("stat hydrated file", entry.path(), err))?;
            set_file_readonly(entry.path(), &meta)?;
        }
    }
    Ok(())
}

fn map_workspace_symlink_err(layer_name: &str, err: WorkspaceError) -> EnvLayerError {
    match err {
        WorkspaceError::SymlinkEscape {
            path,
            target,
            reason,
        } => EnvLayerError::SymlinkEscape {
            layer: layer_name.to_owned(),
            path,
            reason: if target.is_empty() {
                reason
            } else {
                format!("{reason} (target: `{target}`)")
            },
        },
        other => EnvLayerError::Workspace(other),
    }
}

fn write_bytes_atomic(
    tmp_dir: &Path,
    final_path: &Path,
    bytes: &[u8],
) -> Result<(), EnvLayerError> {
    if let Some(parent) = final_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| EnvLayerError::io("create env layer parent dir", parent, err))?;
    }
    fs::create_dir_all(tmp_dir)
        .map_err(|err| EnvLayerError::io("create env layer tmp dir", tmp_dir, err))?;

    let seq = ENV_LAYER_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = tmp_dir.join(format!("meta.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), EnvLayerError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| EnvLayerError::io("create temp meta file", &tmp_path, err))?;
        file.write_all(bytes)
            .map_err(|err| EnvLayerError::io("write temp meta file", &tmp_path, err))?;
        file.flush()
            .map_err(|err| EnvLayerError::io("flush temp meta file", &tmp_path, err))?;
        drop(file);
        fs::rename(&tmp_path, final_path)
            .map_err(|err| EnvLayerError::io("publish env layer meta", final_path, err))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn allocate_env_workspace_id(layer_name: &str, seq: u64) -> Result<WorkspaceId, EnvLayerError> {
    let pid = std::process::id();
    let mut slug = String::with_capacity(layer_name.len().min(32));
    for ch in layer_name.chars() {
        if slug.len() >= 32 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            slug.push(ch);
        } else {
            slug.push('_');
        }
    }
    let trimmed = slug.trim_matches(['-', '_']);
    let raw = if trimmed.is_empty() {
        format!("envlayer-{pid}-{seq}")
    } else {
        format!("envlayer-{pid}-{seq}-{trimmed}")
    };
    WorkspaceId::parse(&raw).map_err(EnvLayerError::from)
}

fn entry_rel_canonical(root: &Path, abs: &Path) -> Result<CanonicalPath, EnvLayerError> {
    let rel = abs
        .strip_prefix(root)
        .map_err(|_| EnvLayerError::InvalidConfig("path escaped workspace root".to_owned()))?;
    let mut joined = String::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                let seg = part.to_str().ok_or_else(|| {
                    EnvLayerError::InvalidConfig("non-UTF-8 path segment".to_owned())
                })?;
                validate_segment(seg)?;
                if !joined.is_empty() {
                    joined.push('/');
                }
                joined.push_str(seg);
            }
            other => {
                return Err(EnvLayerError::InvalidConfig(format!(
                    "unexpected path component {other:?}"
                )));
            }
        }
    }
    Ok(CanonicalPath::parse(&joined)?)
}

fn summarize_stderr(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for ch in trimmed.chars().take(512) {
        out.push(ch);
    }
    out
}

fn has_glob_meta(segment: &str) -> bool {
    segment.contains(['*', '?', '[', ']', '{', '}'])
}

fn normalize_pattern(layer: &str, raw: &str, field: &str) -> Result<String, EnvLayerError> {
    if raw.trim().is_empty() {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{layer}` {field} pattern must not be empty"
        )));
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{layer}` {field} pattern `{raw}` contains control bytes"
        )));
    }
    if raw == "./" {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{layer}` {field} pattern must not be `./`"
        )));
    }
    let norm = raw.strip_prefix("./").unwrap_or(raw);
    if norm.starts_with('/') {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{layer}` {field} pattern `{raw}` must be repository-relative"
        )));
    }
    Ok(norm.to_owned())
}

fn normalize_mount_pattern(layer: &str, raw: &str) -> Result<String, EnvLayerError> {
    let norm = normalize_pattern(layer, raw, "mount_paths")?;
    if norm.contains('\\') {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{layer}` mount_path `{raw}` must not contain backslashes"
        )));
    }
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{layer}` mount_path `{raw}` must not contain drive prefixes"
        )));
    }
    if norm == "."
        || norm
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(EnvLayerError::InvalidConfig(format!(
            "env layer `{layer}` mount_path `{raw}` cannot be `.`, empty segment, or contain `..`"
        )));
    }
    Ok(norm)
}

const fn encode_file_mode(mode: FileMode) -> u8 {
    match mode {
        FileMode::Regular => 1,
        FileMode::Executable => 2,
        FileMode::Directory => 3,
        FileMode::Symlink => 4,
    }
}

const fn encode_layer_mode(mode: EnvLayerMode) -> u8 {
    match mode {
        EnvLayerMode::Cow => 1,
        EnvLayerMode::ReadOnly => 2,
    }
}

const fn host_target_abi() -> &'static str {
    if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else if cfg!(target_os = "macos") {
        "macho"
    } else {
        "unknown"
    }
}

fn update_u32_len(
    hasher: &mut blake3::Hasher,
    len: usize,
    field: &str,
) -> Result<(), EnvLayerError> {
    let encoded = u32::try_from(len).map_err(|_| {
        EnvLayerError::InvalidConfig(format!("{field} length {len} exceeds u32::MAX"))
    })?;
    hasher.update(&encoded.to_be_bytes());
    Ok(())
}

fn update_len_prefixed(
    hasher: &mut blake3::Hasher,
    bytes: &[u8],
    field: &str,
) -> Result<(), EnvLayerError> {
    update_u32_len(hasher, bytes.len(), field)?;
    hasher.update(bytes);
    Ok(())
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
}

async fn run_blocking<F, T>(f: F) -> Result<T, EnvLayerError>
where
    F: FnOnce() -> Result<T, EnvLayerError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| EnvLayerError::TaskJoin(err.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_spec() -> EnvLayerSpec {
        EnvLayerSpec {
            name: "node".to_owned(),
            key_files: vec!["pnpm-lock.yaml".to_owned(), "package.json".to_owned()],
            install_command: vec!["pnpm".to_owned(), "install".to_owned()],
            mount_paths: vec!["node_modules".to_owned()],
            mode: EnvLayerMode::Cow,
            env_allowlist: vec!["PATH".to_owned(), "AWS_SECRET_ACCESS_KEY".to_owned()],
            timeout_secs: Some(60),
            toolchain_hash: "node-22".to_owned(),
        }
    }

    #[test]
    fn env_layer_key_compute_is_deterministic_and_sensitive_to_inputs() -> TestResult {
        let spec = sample_spec();
        let pkg = CanonicalPath::parse("package.json")?;
        let lock = CanonicalPath::parse("pnpm-lock.yaml")?;
        let b1 = BlobId::hash_bytes(b"{\"name\":\"app\"}");
        let b2 = BlobId::hash_bytes(b"lock-v9");

        let env = BTreeMap::from([("PATH".to_owned(), "/usr/bin".to_owned())]);
        let key_a = EnvLayerKey::compute(
            &spec,
            &[
                (pkg.clone(), FileMode::Regular, b1),
                (lock.clone(), FileMode::Regular, b2),
            ],
            &env,
        )?;
        let key_b = EnvLayerKey::compute(
            &spec,
            &[
                (lock.clone(), FileMode::Regular, b2),
                (pkg.clone(), FileMode::Regular, b1),
            ],
            &env,
        )?;
        assert_eq!(key_a, key_b);
        assert_eq!(EnvLayerKey::from_hex(&key_a.to_hex())?, key_a);

        let mut ro_spec = spec.clone();
        ro_spec.mode = EnvLayerMode::ReadOnly;
        let key_ro = EnvLayerKey::compute(
            &ro_spec,
            &[(pkg, FileMode::Regular, b1), (lock, FileMode::Regular, b2)],
            &env,
        )?;
        assert_ne!(key_a, key_ro);
        Ok(())
    }

    #[test]
    fn install_sandbox_config_intersects_ceiling_and_strips_dangerous_keys() -> TestResult {
        let spec = sample_spec();
        let base = SandboxConfig::default()
            .with_env_ceiling_allowlist(Some(vec![
                "PATH".to_owned(),
                "AWS_SECRET_ACCESS_KEY".to_owned(),
            ]))
            .with_extra_env(BTreeMap::from([
                ("DVALIN_TOKEN".to_owned(), "secret-token".to_owned()),
                ("SAFE_VAR".to_owned(), "ok".to_owned()),
            ]));

        let (cfg, filtered) = build_install_sandbox_config(&spec, &base)?;
        assert_eq!(cfg.env_allowlist, vec!["PATH"]);
        assert!(!cfg.extra_env.contains_key("DVALIN_TOKEN"));
        assert_eq!(
            cfg.extra_env.get("SAFE_VAR").map(String::as_str),
            Some("ok")
        );
        assert!(!filtered.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!filtered.contains_key("DVALIN_TOKEN"));
        Ok(())
    }
}
