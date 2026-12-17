//! Deterministic `BLAKE3` Action Cache and workspace artifact hydration (`M3-B1`).
//!
//! Computes domain-separated [`ActionKey`] digests over target inputs, sorted dependency keys,
//! toolchain digests, commands, and strictly allowlisted environment variables; persists
//! [`ActionResult`] index entries atomically under a local cache directory; stores stdio and
//! canonical artifact Merkle trees in [`CasStore`]; and hydrates cached outputs directly into
//! workspaces without re-executing build or test commands.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use dvalin_core::{
    ACTION_DOMAIN_PREFIX, BlobId, CanonicalPath, CasStore, DvalinError, EntryKind, FileMode,
    LeafEntry, LeafKind, MAX_PATH_BYTES, MAX_SEGMENT_BYTES, ObjectId, Tree, TreeId,
    build_merkle_tree, validate_segment, validate_symlink_chains, validate_symlink_target,
    validate_tree_case_collisions,
};
use dvalin_proto::v1::ForgeTrustTier;
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use walkdir::WalkDir;

const DIGEST_LEN: usize = 32;
const HEX_LEN: usize = 64;
const MAX_TREE_DEPTH: usize = 256;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Structured errors returned by [`ActionKey`] computation, [`ActionCache`] lookup/recording,
/// and artifact hydration.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ActionCacheError {
    /// Filesystem I/O failure during index persistence, output collection, or artifact hydration.
    #[error("action cache I/O error during {operation} on `{path}`: {source}")]
    Io {
        /// Human-readable operation description.
        operation: &'static str,
        /// Filesystem path involved in the failure.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Core domain validation, Merkle tree, or CAS backend error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// JSON serialization or deserialization failure for persisted [`ActionResult`] entries.
    #[error("action cache serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Output glob pattern failed compilation.
    #[error("invalid output glob pattern: {0}")]
    InvalidGlob(#[from] globset::Error),

    /// Path traversal, root escape, or unsafe symlink target was rejected.
    #[error("unsafe path `{path}` rejected: {reason}")]
    PathTraversal {
        /// Rejected relative path, glob pattern, or symlink target.
        path: String,
        /// Explanation of the containment violation.
        reason: String,
    },

    /// Malformed action key input, hex digest, or inconsistent cache record.
    #[error("invalid action cache input: {0}")]
    InvalidInput(String),

    /// Background blocking filesystem task failed to join.
    #[error("action cache background task failed: {0}")]
    TaskJoin(String),
}

impl ActionCacheError {
    fn io(operation: &'static str, path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            source,
        }
    }
}

/// Deterministic 32-byte `BLAKE3` digest identifying a cached CI action invocation.
///
/// Serializes as a 64-character lowercase hexadecimal string.
///
/// # Examples
///
/// ```
/// use dvalin_core::BlobId;
/// use dvalin_forge::action_cache::{ActionKey, ActionKeyInput};
///
/// let input = ActionKeyInput::new(
///     "//crates/dvalin-core:test",
///     BlobId::hash_bytes(b"source-tree"),
///     "rustc-1.100.1",
///     ["cargo", "test", "-p", "dvalin-core"],
/// );
/// let key = input.compute_key()?;
/// let parsed: ActionKey = key.to_hex().parse()?;
/// assert_eq!(key, parsed);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionKey([u8; DIGEST_LEN]);

impl ActionKey {
    /// Wraps a raw 32-byte action key digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    /// Formats this action key as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parses a 64-character hexadecimal string into an [`ActionKey`].
    ///
    /// # Errors
    ///
    /// Returns [`ActionCacheError::InvalidInput`] if `hex` is not 64 valid hex characters.
    pub fn from_hex(hex: &str) -> Result<Self, ActionCacheError> {
        decode_hex(hex).map(Self)
    }

    /// Wraps an arbitrary byte slice after checking its length equals 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ActionCacheError::InvalidInput`] if `slice.len() != 32`.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, ActionCacheError> {
        let bytes: [u8; DIGEST_LEN] = slice.try_into().map_err(|_| {
            ActionCacheError::InvalidInput(format!(
                "invalid action key digest length: expected {DIGEST_LEN} bytes, got {}",
                slice.len()
            ))
        })?;
        Ok(Self(bytes))
    }

    /// Computes a deterministic, domain-separated `BLAKE3` [`ActionKey`] from `input`.
    ///
    /// Uses [`ACTION_DOMAIN_PREFIX`] and canonical length-prefixed encoding over:
    /// `target_name`, `target_merkle`, sorted `deps`, `toolchain_hash`, `command`, and
    /// lexicographically sorted environment entries strictly filtered by `env_allowlist`.
    ///
    /// # Errors
    ///
    /// Returns [`ActionCacheError::InvalidInput`] if any field or collection length exceeds
    /// canonical `u32` framing bounds.
    pub fn compute(input: &ActionKeyInput) -> Result<Self, ActionCacheError> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ACTION_DOMAIN_PREFIX);

        update_len_prefixed(&mut hasher, input.target_name.as_bytes(), "target_name")?;
        hasher.update(input.target_merkle.as_bytes());

        let mut sorted_deps: Vec<(&str, &[u8; DIGEST_LEN])> = input
            .deps
            .iter()
            .map(|(name, key)| (name.as_str(), key.as_bytes()))
            .collect();
        sorted_deps.sort_unstable();
        update_u32_len(&mut hasher, sorted_deps.len(), "deps count")?;
        for (dep_name, dep_bytes) in sorted_deps {
            update_len_prefixed(&mut hasher, dep_name.as_bytes(), "dep_name")?;
            hasher.update(dep_bytes);
        }

        update_len_prefixed(
            &mut hasher,
            input.toolchain_hash.as_bytes(),
            "toolchain_hash",
        )?;

        update_len_prefixed(&mut hasher, input.target_os.as_bytes(), "target_os")?;
        update_len_prefixed(&mut hasher, input.target_arch.as_bytes(), "target_arch")?;
        update_len_prefixed(&mut hasher, input.target_abi.as_bytes(), "target_abi")?;

        let mut sorted_outputs: Vec<&str> =
            input.declared_outputs.iter().map(String::as_str).collect();
        sorted_outputs.sort_unstable();
        update_u32_len(&mut hasher, sorted_outputs.len(), "declared_outputs count")?;
        for output in sorted_outputs {
            update_len_prefixed(&mut hasher, output.as_bytes(), "declared_output")?;
        }

        update_u32_len(&mut hasher, input.command.len(), "command arg count")?;
        for arg in &input.command {
            update_len_prefixed(&mut hasher, arg.as_bytes(), "command arg")?;
        }

        let filtered_env = input.filtered_env();
        update_u32_len(&mut hasher, filtered_env.len(), "filtered env count")?;
        for (k, v) in &filtered_env {
            update_len_prefixed(&mut hasher, k.as_bytes(), "env key")?;
            update_len_prefixed(&mut hasher, v.as_bytes(), "env value")?;
        }

        match input.importer_dep_digest {
            None => {
                hasher.update(&[0x00]);
            }
            Some(digest) => {
                hasher.update(&[0x01]);
                hasher.update(digest.as_bytes());
            }
        }

        let mut sorted_layers: Vec<(&str, &[u8; DIGEST_LEN])> = input
            .env_layer_keys
            .iter()
            .map(|(name, digest)| (name.as_str(), digest.as_bytes()))
            .collect();
        sorted_layers.sort_unstable();
        update_u32_len(&mut hasher, sorted_layers.len(), "env_layer_keys count")?;
        for (layer_name, digest_bytes) in sorted_layers {
            update_len_prefixed(&mut hasher, layer_name.as_bytes(), "env_layer_name")?;
            hasher.update(digest_bytes);
        }

        Ok(Self(*hasher.finalize().as_bytes()))
    }
}

impl From<[u8; DIGEST_LEN]> for ActionKey {
    fn from(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for ActionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ActionKey({})", self.to_hex())
    }
}

impl fmt::Display for ActionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for ActionKey {
    type Err = ActionCacheError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for ActionKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ActionKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex = String::deserialize(deserializer)?;
        Self::from_hex(&hex).map_err(serde::de::Error::custom)
    }
}

/// Trust tier partitioning Action Cache reads and writes to prevent pull-request cache
/// poisoning.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CacheTrustTier {
    /// Trusted branch (`main`) cache tier (`<cache_dir>/actions/main/`).
    #[default]
    Main,
    /// Untrusted pull-request cache tier (`<cache_dir>/actions/pr/` with read-only fallback to
    /// `main/`).
    PullRequest,
}

impl From<ForgeTrustTier> for CacheTrustTier {
    fn from(tier: ForgeTrustTier) -> Self {
        match tier {
            ForgeTrustTier::Main => Self::Main,
            ForgeTrustTier::Pr => Self::PullRequest,
        }
    }
}

/// Canonical inputs hashed into a deterministic [`ActionKey`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionKeyInput {
    /// Target identifier (for example, `//crates/dvalin-core:build`).
    pub target_name: String,
    /// Merkle or content digest of the target's input sources and declared inputs.
    pub target_merkle: BlobId,
    /// Dependency `(dep_name, dep_key)` pairs (order-independent when hashed).
    pub deps: Vec<(String, ActionKey)>,
    /// Toolchain version or binary digest used by the action.
    pub toolchain_hash: String,
    /// Target operating system identifier (defaults to `std::env::consts::OS`).
    pub target_os: String,
    /// Target CPU architecture identifier (defaults to `std::env::consts::ARCH`).
    pub target_arch: String,
    /// Target ABI/environment identifier.
    pub target_abi: String,
    /// Declared workspace-relative output paths or glob patterns.
    pub declared_outputs: Vec<String>,
    /// Command executable and arguments invoked for this action.
    pub command: Vec<String>,
    /// Environment variable names permitted to affect cache keys and sandbox execution.
    pub env_allowlist: Vec<String>,
    /// Provided environment map; any key absent from `env_allowlist` is strictly ignored.
    pub env: BTreeMap<String, String>,
    /// Optional resolved dependency-lockfile importer digest mixed into cache key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importer_dep_digest: Option<BlobId>,
    /// Optional sorted/unsorted `(layer_name, env_layer_key)` digests bound into cache key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_layer_keys: Vec<(String, BlobId)>,
}

fn default_target_abi() -> String {
    if cfg!(target_env = "gnu") {
        "gnu".to_owned()
    } else if cfg!(target_env = "musl") {
        "musl".to_owned()
    } else if cfg!(target_env = "msvc") {
        "msvc".to_owned()
    } else if cfg!(target_os = "macos") {
        "macho".to_owned()
    } else {
        "unknown".to_owned()
    }
}

impl ActionKeyInput {
    /// Constructs an [`ActionKeyInput`] with host target platform metadata, empty dependencies,
    /// empty declared outputs, empty allowlist, and empty environment.
    #[must_use]
    pub fn new(
        target_name: impl Into<String>,
        target_merkle: BlobId,
        toolchain_hash: impl Into<String>,
        command: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            target_name: target_name.into(),
            target_merkle,
            deps: Vec::new(),
            toolchain_hash: toolchain_hash.into(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            target_abi: default_target_abi(),
            declared_outputs: Vec::new(),
            command: command.into_iter().map(Into::into).collect(),
            env_allowlist: Vec::new(),
            env: BTreeMap::new(),
            importer_dep_digest: None,
            env_layer_keys: Vec::new(),
        }
    }

    /// Sets the optional resolved dependency-lockfile importer digest mixed into [`ActionKey`].
    #[must_use]
    pub const fn with_importer_dep_digest(mut self, digest: Option<BlobId>) -> Self {
        self.importer_dep_digest = digest;
        self
    }

    /// Sets shared environment layer `(layer_name, layer_key)` bindings mixed into [`ActionKey`].
    #[must_use]
    pub fn with_env_layer_keys(
        mut self,
        layers: impl IntoIterator<Item = (impl Into<String>, BlobId)>,
    ) -> Self {
        self.env_layer_keys = layers
            .into_iter()
            .map(|(name, digest)| (name.into(), digest))
            .collect();
        self
    }

    /// Sets the target platform `(target_os, target_arch, target_abi)` tuple.
    #[must_use]
    pub fn with_target_platform(
        mut self,
        target_os: impl Into<String>,
        target_arch: impl Into<String>,
        target_abi: impl Into<String>,
    ) -> Self {
        self.target_os = target_os.into();
        self.target_arch = target_arch.into();
        self.target_abi = target_abi.into();
        self
    }

    /// Sets the declared output paths or glob patterns bound into the [`ActionKey`].
    #[must_use]
    pub fn with_outputs(mut self, outputs: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.declared_outputs = outputs.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the dependency `(dep_name, dep_key)` list.
    #[must_use]
    pub fn with_deps(
        mut self,
        deps: impl IntoIterator<Item = (impl Into<String>, ActionKey)>,
    ) -> Self {
        self.deps = deps
            .into_iter()
            .map(|(name, key)| (name.into(), key))
            .collect();
        self
    }

    /// Sets the environment variable allowlist.
    #[must_use]
    pub fn with_env_allowlist(
        mut self,
        allowlist: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.env_allowlist = allowlist.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the candidate environment variable map (non-allowlisted keys are stripped on hashing).
    #[must_use]
    pub fn with_env(
        mut self,
        env: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        self.env = env.into_iter().map(|(k, v)| (k.into(), v.into())).collect();
        self
    }

    /// Populates `env` from the current OS process environment (`std::env::vars()`).
    #[must_use]
    pub fn with_process_env(mut self) -> Self {
        self.env = std::env::vars().collect();
        self
    }

    /// Returns the lexicographically sorted environment entries matching `env_allowlist`.
    ///
    /// Non-allowlisted variables (such as `PATH`, `HOME`, `USER`, or ambient secrets) are
    /// strictly omitted.
    #[must_use]
    pub fn filtered_env(&self) -> BTreeMap<String, String> {
        let allowset: BTreeSet<&str> = self.env_allowlist.iter().map(String::as_str).collect();
        self.env
            .iter()
            .filter(|(k, _)| allowset.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Computes the deterministic [`ActionKey`] for this input.
    ///
    /// # Errors
    ///
    /// Returns [`ActionCacheError::InvalidInput`] if any field or collection length exceeds `u32`
    /// framing limits.
    pub fn compute_key(&self) -> Result<ActionKey, ActionCacheError> {
        ActionKey::compute(self)
    }
}

/// Single output file or symlink recorded in an [`ActionResult`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ArchivedArtifact {
    /// Validated workspace-relative canonical path of the produced artifact.
    pub path: CanonicalPath,
    /// `BLAKE3` CAS blob digest of the file payload or symlink target string.
    pub blob: BlobId,
    /// Uncompressed byte length of the CAS blob payload.
    pub size: u64,
    /// POSIX-compatible file mode (`Regular`, `Executable`, or `Symlink`).
    pub mode: FileMode,
}

/// Cached outcome, stdio CAS references, and output artifacts for an executed action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResult {
    /// Deterministic cache key for this action invocation.
    pub key: ActionKey,
    /// Process exit code recorded from execution.
    pub exit_code: i32,
    /// CAS blob digest containing captured standard output bytes.
    pub stdout_blob: BlobId,
    /// CAS blob digest containing captured standard error bytes.
    pub stderr_blob: BlobId,
    /// Canonical root CAS [`TreeId`] containing all archived output artifacts, if any exist.
    pub artifact_tree: Option<TreeId>,
    /// Deterministically sorted list of archived outputs matching `artifact_tree`.
    pub outputs: Vec<ArchivedArtifact>,
    /// Recorded action execution duration in milliseconds.
    pub duration_ms: u64,
    /// Unix epoch creation timestamp in milliseconds.
    pub created_at_ms: u64,
}

/// Borrowed execution capture submitted to [`ActionCache::record_execution`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionRecord<'a> {
    /// Deterministic action cache key computed via [`ActionKeyInput::compute_key`].
    pub key: ActionKey,
    /// Process exit code returned by the action.
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: &'a [u8],
    /// Captured standard error bytes.
    pub stderr: &'a [u8],
    /// Root directory of the workspace where the action ran and wrote outputs.
    pub workspace_root: &'a Path,
    /// Declared workspace-relative output paths or glob patterns (must stay within `workspace_root`).
    pub declared_outputs: &'a [String],
    /// Action execution wall time in milliseconds.
    pub duration_ms: u64,
    /// Optional explicit creation timestamp in Unix epoch milliseconds (defaults to current time).
    pub created_at_ms: Option<u64>,
}

impl<'a> ExecutionRecord<'a> {
    /// Creates an [`ExecutionRecord`] for recording an action execution in [`ActionCache`].
    #[must_use]
    pub const fn new(
        key: ActionKey,
        exit_code: i32,
        stdout: &'a [u8],
        stderr: &'a [u8],
        workspace_root: &'a Path,
        declared_outputs: &'a [String],
        duration_ms: u64,
    ) -> Self {
        Self {
            key,
            exit_code,
            stdout,
            stderr,
            workspace_root,
            declared_outputs,
            duration_ms,
            created_at_ms: None,
        }
    }

    /// Overrides the `created_at_ms` timestamp recorded in [`ActionResult`].
    #[must_use]
    pub const fn with_created_at_ms(mut self, created_at_ms: u64) -> Self {
        self.created_at_ms = Some(created_at_ms);
        self
    }
}

/// Summary counts returned by a single [`ActionCache::hydrate_artifacts`] call.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationStats {
    /// Number of output files and symlinks materialized into the workspace.
    pub files: u64,
    /// Total uncompressed bytes materialized (file payload bytes plus symlink target bytes).
    pub bytes: u64,
}

/// Cumulative lookup and hydration counters tracked by [`ActionCache`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCacheStats {
    /// Cache lookups returning a complete, CAS-verified [`ActionResult`].
    pub hits: u64,
    /// Cache lookups missing an index file or missing one or more referenced CAS objects.
    pub misses: u64,
    /// Cumulative number of output files and symlinks hydrated into workspaces.
    pub hydrated_files: u64,
    /// Cumulative uncompressed bytes hydrated into workspaces.
    pub hydrated_bytes: u64,
}

struct ActionCacheInner {
    cache_dir: PathBuf,
    main_actions_dir: PathBuf,
    pr_actions_dir: PathBuf,
    tmp_dir: PathBuf,
    cas: Arc<dyn CasStore>,
    stats: Mutex<ActionCacheStats>,
}

/// Local atomic index + CAS-backed Action Cache (`M3-B1`).
///
/// Stores [`ActionResult`] metadata atomically under `<cache_dir>/actions/<tier>/<ab>/<cd>/<key>.json`
/// (`main` or `pr`) while persisting `stdout`, `stderr`, output blobs, and canonical output [`Tree`]
/// objects in [`CasStore`].
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
/// use dvalin_core::{BlobId, CasStore};
/// use dvalin_forge::action_cache::{ActionCache, ActionKeyInput, ExecutionRecord};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let dir = tempfile::tempdir()?;
/// let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(dir.path().join("cas")))?);
/// let cache = ActionCache::new(dir.path().join("ac"), Arc::clone(&cas) as Arc<dyn CasStore>)?;
/// let ws1 = dir.path().join("ws1");
/// let ws2 = dir.path().join("ws2");
/// std::fs::create_dir_all(ws1.join("out"))?;
/// std::fs::write(ws1.join("out/hello.txt"), b"cached output")?;
///
/// let key = ActionKeyInput::new("//app:gen", BlobId::hash_bytes(b"src"), "tc", ["gen"]).compute_key()?;
/// let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// rt.block_on(async {
///     let outputs = vec!["out/*.txt".to_owned()];
///     let _ = cache
///         .record_execution(ExecutionRecord::new(key, 0, b"ok", b"", &ws1, &outputs, 5))
///         .await?;
///     let hit = cache.get(&key).await?.ok_or("expected cache hit")?;
///     let stats = cache.hydrate_artifacts(&hit, &ws2).await?;
///     assert_eq!(stats.files, 1);
///     assert_eq!(std::fs::read(ws2.join("out/hello.txt"))?, b"cached output");
///     Ok::<(), Box<dyn std::error::Error>>(())
/// })?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ActionCache {
    inner: Arc<ActionCacheInner>,
}

impl fmt::Debug for ActionCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCache")
            .field("cache_dir", &self.inner.cache_dir)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl ActionCache {
    /// Initializes an [`ActionCache`] rooted at `cache_dir` backed by `cas`.
    ///
    /// Creates `<cache_dir>/actions/main`, `<cache_dir>/actions/pr`, and `<cache_dir>/tmp` if they
    /// do not exist.
    ///
    /// # Errors
    ///
    /// Returns [`ActionCacheError::Io`] if directory initialization fails.
    pub fn new(
        cache_dir: impl Into<PathBuf>,
        cas: Arc<dyn CasStore>,
    ) -> Result<Self, ActionCacheError> {
        let cache_dir = cache_dir.into();
        let main_actions_dir = cache_dir.join("actions").join("main");
        let pr_actions_dir = cache_dir.join("actions").join("pr");
        let tmp_dir = cache_dir.join("tmp");

        fs::create_dir_all(&main_actions_dir).map_err(|err| {
            ActionCacheError::io("create main action cache dir", &main_actions_dir, err)
        })?;
        fs::create_dir_all(&pr_actions_dir).map_err(|err| {
            ActionCacheError::io("create pr action cache dir", &pr_actions_dir, err)
        })?;
        fs::create_dir_all(&tmp_dir)
            .map_err(|err| ActionCacheError::io("create action cache tmp dir", &tmp_dir, err))?;

        Ok(Self {
            inner: Arc::new(ActionCacheInner {
                cache_dir,
                main_actions_dir,
                pr_actions_dir,
                tmp_dir,
                cas,
                stats: Mutex::new(ActionCacheStats::default()),
            }),
        })
    }

    /// Returns the root directory path used for persisted action index records.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.inner.cache_dir
    }

    /// Returns a reference to the backing [`CasStore`].
    #[must_use]
    pub fn cas(&self) -> &Arc<dyn CasStore> {
        &self.inner.cas
    }

    /// Returns the deterministic sharded JSON index path for `key` under [`CacheTrustTier::Main`].
    #[must_use]
    pub fn result_path(&self, key: &ActionKey) -> PathBuf {
        self.result_path_for_tier(key, CacheTrustTier::Main)
    }

    /// Returns the deterministic sharded JSON index path for `key` in the specified `tier`.
    #[must_use]
    pub fn result_path_for_tier(&self, key: &ActionKey, tier: CacheTrustTier) -> PathBuf {
        let hex = key.to_hex();
        let tier_dir = match tier {
            CacheTrustTier::Main => &self.inner.main_actions_dir,
            CacheTrustTier::PullRequest => &self.inner.pr_actions_dir,
        };
        tier_dir
            .join(&hex[..2])
            .join(&hex[2..4])
            .join(format!("{hex}.json"))
    }

    /// Returns a consistent point-in-time snapshot of [`ActionCacheStats`].
    #[must_use]
    pub fn stats(&self) -> ActionCacheStats {
        let guard = self
            .inner
            .stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }

    /// Looks up a cached [`ActionResult`] for `key` in [`CacheTrustTier::Main`], verifying all
    /// referenced CAS objects exist.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`ActionCache::get_for_tier`].
    pub async fn get(&self, key: &ActionKey) -> Result<Option<ActionResult>, ActionCacheError> {
        self.get_for_tier(key, CacheTrustTier::Main).await
    }

    /// Looks up a cached [`ActionResult`] for `key` under `tier`, verifying all referenced CAS
    /// objects exist.
    ///
    /// When `tier` is [`CacheTrustTier::PullRequest`], checks `<cache_dir>/actions/pr/` first and
    /// falls back read-only to `<cache_dir>/actions/main/` on miss without promoting or mutating
    /// `main`.
    ///
    /// # Errors
    ///
    /// Returns [`ActionCacheError::Io`] on unreadable index files,
    /// [`ActionCacheError::Serialization`] on malformed index JSON,
    /// [`ActionCacheError::InvalidInput`] if the index key mismatches or metadata is inconsistent,
    /// or [`ActionCacheError::Core`] on CAS backend storage errors.
    pub async fn get_for_tier(
        &self,
        key: &ActionKey,
        tier: CacheTrustTier,
    ) -> Result<Option<ActionResult>, ActionCacheError> {
        let lookup_tiers: &[CacheTrustTier] = match tier {
            CacheTrustTier::Main => &[CacheTrustTier::Main],
            CacheTrustTier::PullRequest => &[CacheTrustTier::PullRequest, CacheTrustTier::Main],
        };

        for &candidate_tier in lookup_tiers {
            if let Some(result) = self.read_and_verify_tier(key, candidate_tier).await? {
                self.record_hit();
                return Ok(Some(result));
            }
        }

        self.record_miss();
        Ok(None)
    }

    async fn read_and_verify_tier(
        &self,
        key: &ActionKey,
        tier: CacheTrustTier,
    ) -> Result<Option<ActionResult>, ActionCacheError> {
        let index_path = self.result_path_for_tier(key, tier);
        let raw_opt = run_blocking(move || match fs::read(&index_path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ActionCacheError::io(
                "read action cache index",
                index_path,
                err,
            )),
        })
        .await?;

        let Some(raw) = raw_opt else {
            return Ok(None);
        };

        let result: ActionResult = serde_json::from_slice(&raw)?;
        if &result.key != key {
            return Err(ActionCacheError::InvalidInput(format!(
                "action cache index key mismatch: expected {key}, found {}",
                result.key
            )));
        }

        if !verify_result_cas_objects(&result, self.inner.cas.as_ref()).await? {
            return Ok(None);
        }

        Ok(Some(result))
    }

    /// Ingests stdio and matching declared workspace outputs into [`CasStore`], builds a
    /// canonical output Merkle [`Tree`], and atomically persists the resulting [`ActionResult`]
    /// into [`CacheTrustTier::Main`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`ActionCache::record_for_tier`].
    pub async fn record_execution(
        &self,
        record: ExecutionRecord<'_>,
    ) -> Result<ActionResult, ActionCacheError> {
        self.record_for_tier(record, CacheTrustTier::Main).await
    }

    /// Ingests stdio and matching declared workspace outputs into [`CasStore`], builds a
    /// canonical output Merkle [`Tree`], and atomically persists the resulting [`ActionResult`]
    /// strictly into `tier` (`actions/main/` for [`CacheTrustTier::Main`], or `actions/pr/` for
    /// [`CacheTrustTier::PullRequest`]).
    ///
    /// Enforces strict workspace containment on `declared_outputs` (rejecting absolute paths,
    /// backslashes, `..` traversal segments, symlinked directory traversal, and workspace-escaping
    /// symlink targets).
    ///
    /// # Errors
    ///
    /// Returns [`ActionCacheError::PathTraversal`] if any output path or symlink escapes the
    /// workspace, [`ActionCacheError::InvalidGlob`] if a glob pattern is malformed,
    /// [`ActionCacheError::Io`] on filesystem errors, or [`ActionCacheError::Core`] on CAS
    /// failures.
    pub async fn record_for_tier(
        &self,
        record: ExecutionRecord<'_>,
        tier: CacheTrustTier,
    ) -> Result<ActionResult, ActionCacheError> {
        let result = self.stage_execution(record).await?;
        self.publish_result(&result, tier).await?;
        Ok(result)
    }

    pub(crate) async fn stage_execution(
        &self,
        record: ExecutionRecord<'_>,
    ) -> Result<ActionResult, ActionCacheError> {
        let validated_patterns = validate_declared_outputs(record.declared_outputs)?;
        let ws_root = record.workspace_root.to_path_buf();

        let collected =
            run_blocking(move || collect_workspace_outputs(&ws_root, &validated_patterns)).await?;

        let stdout_blob = self.inner.cas.put_blob(record.stdout).await?;
        let stderr_blob = self.inner.cas.put_blob(record.stderr).await?;

        let mut leaf_entries = Vec::with_capacity(collected.len());
        let mut archived_outputs = Vec::with_capacity(collected.len());

        for item in collected {
            let blob = self.inner.cas.put_blob(&item.bytes).await?;
            let size = u64::try_from(item.bytes.len()).map_err(|_| {
                ActionCacheError::InvalidInput(format!(
                    "artifact `{}` size exceeds u64::MAX",
                    item.path
                ))
            })?;
            let kind = match item.mode {
                FileMode::Regular | FileMode::Executable => LeafKind::Blob { id: blob, size },
                FileMode::Symlink => LeafKind::Symlink { target: blob },
                FileMode::Directory => {
                    return Err(ActionCacheError::InvalidInput(format!(
                        "unexpected directory mode for output `{}`",
                        item.path
                    )));
                }
            };
            leaf_entries.push(LeafEntry::new(item.path.clone(), item.mode, kind)?);
            archived_outputs.push(ArchivedArtifact {
                path: item.path,
                blob,
                size,
                mode: item.mode,
            });
        }

        let artifact_tree = if leaf_entries.is_empty() {
            None
        } else {
            let snapshot = build_merkle_tree(leaf_entries)?;
            for tree in snapshot.trees.values() {
                let _ = self.inner.cas.put_tree(tree).await?;
            }
            Some(snapshot.root)
        };

        Ok(ActionResult {
            key: record.key,
            exit_code: record.exit_code,
            stdout_blob,
            stderr_blob,
            artifact_tree,
            outputs: archived_outputs,
            duration_ms: record.duration_ms,
            created_at_ms: record.created_at_ms.unwrap_or_else(current_epoch_ms),
        })
    }

    pub(crate) async fn publish_result(
        &self,
        result: &ActionResult,
        tier: CacheTrustTier,
    ) -> Result<(), ActionCacheError> {
        let encoded = serde_json::to_vec_pretty(result)?;
        let final_path = self.result_path_for_tier(&result.key, tier);
        let tmp_dir = self.inner.tmp_dir.clone();
        run_blocking(move || write_bytes_atomic(&tmp_dir, &final_path, &encoded)).await
    }

    /// Hydrates all output artifacts referenced by `result.artifact_tree` from [`CasStore`] into
    /// `workspace_root` without executing any action command.
    ///
    /// Restores regular files (`0o644`), executable files (`0o755` on `Unix`), and validated
    /// relative symlinks (verified via [`validate_symlink_target`]). Creates intermediate parent
    /// directories safely while rejecting pre-existing symlinked directory traversals.
    ///
    /// # Errors
    ///
    /// Returns [`ActionCacheError::PathTraversal`] if any entry or symlink escapes `workspace_root`,
    /// [`ActionCacheError::InvalidInput`] if `result` has inconsistent metadata or size mismatches,
    /// [`ActionCacheError::Core`] if CAS objects are missing or corrupted, or
    /// [`ActionCacheError::Io`] on filesystem write failures.
    pub async fn hydrate_artifacts(
        &self,
        result: &ActionResult,
        workspace_root: &Path,
    ) -> Result<HydrationStats, ActionCacheError> {
        let Some(root_tree) = result.artifact_tree else {
            if !result.outputs.is_empty() {
                return Err(ActionCacheError::InvalidInput(
                    "action result has outputs without an artifact_tree".to_owned(),
                ));
            }
            return Ok(HydrationStats::default());
        };

        let leaves = collect_hydration_leaves(root_tree, self.inner.cas.as_ref()).await?;
        validate_hydrated_tree_invariants(&leaves)?;
        let ws_root = workspace_root.to_path_buf();
        let tmp_dir = self.inner.tmp_dir.clone();

        let stats =
            run_blocking(move || materialize_hydrated_leaves(&ws_root, &tmp_dir, &leaves)).await?;

        self.record_hydration(stats);
        Ok(stats)
    }

    fn record_hit(&self) {
        let mut guard = self
            .inner
            .stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.hits = guard.hits.saturating_add(1);
    }

    fn record_miss(&self) {
        let mut guard = self
            .inner
            .stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.misses = guard.misses.saturating_add(1);
    }

    fn record_hydration(&self, stats: HydrationStats) {
        let mut guard = self
            .inner
            .stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.hydrated_files = guard.hydrated_files.saturating_add(stats.files);
        guard.hydrated_bytes = guard.hydrated_bytes.saturating_add(stats.bytes);
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
}

fn update_u32_len(
    hasher: &mut blake3::Hasher,
    len: usize,
    field: &str,
) -> Result<(), ActionCacheError> {
    let encoded = u32::try_from(len).map_err(|_| {
        ActionCacheError::InvalidInput(format!("{field} length {len} exceeds u32::MAX"))
    })?;
    hasher.update(&encoded.to_be_bytes());
    Ok(())
}

fn update_len_prefixed(
    hasher: &mut blake3::Hasher,
    bytes: &[u8],
    field: &str,
) -> Result<(), ActionCacheError> {
    update_u32_len(hasher, bytes.len(), field)?;
    hasher.update(bytes);
    Ok(())
}

fn encode_hex(bytes: &[u8; DIGEST_LEN]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(HEX_LEN);
    for &byte in bytes {
        out.push(char::from(LUT[usize::from(byte >> 4)]));
        out.push(char::from(LUT[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{byte:02x}")),
    }
}

fn decode_hex(input: &str) -> Result<[u8; DIGEST_LEN], ActionCacheError> {
    if input.len() != HEX_LEN {
        return Err(ActionCacheError::InvalidInput(format!(
            "invalid action key hex `{input}`: expected {HEX_LEN} characters, got {}",
            input.len()
        )));
    }

    let raw = input.as_bytes();
    let mut out = [0u8; DIGEST_LEN];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(raw[idx * 2]).map_err(|reason| {
            ActionCacheError::InvalidInput(format!("invalid action key hex `{input}`: {reason}"))
        })?;
        let lo = decode_hex_nibble(raw[idx * 2 + 1]).map_err(|reason| {
            ActionCacheError::InvalidInput(format!("invalid action key hex `{input}`: {reason}"))
        })?;
        *slot = (hi << 4) | lo;
    }

    Ok(out)
}

async fn run_blocking<F, T>(f: F) -> Result<T, ActionCacheError>
where
    F: FnOnce() -> Result<T, ActionCacheError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| ActionCacheError::TaskJoin(err.to_string()))?
}

enum OutputPattern {
    Exact(CanonicalPath),
    Glob {
        static_prefix: Vec<String>,
        glob: Glob,
    },
}

fn has_glob_meta(segment: &str) -> bool {
    segment.contains(['*', '?', '[', ']', '{', '}'])
}

fn validate_declared_outputs(declared: &[String]) -> Result<Vec<OutputPattern>, ActionCacheError> {
    let mut out = Vec::with_capacity(declared.len());
    for raw in declared {
        out.push(validate_single_output_pattern(raw)?);
    }
    Ok(out)
}

fn validate_single_output_pattern(raw: &str) -> Result<OutputPattern, ActionCacheError> {
    if raw.is_empty() {
        return Err(ActionCacheError::InvalidInput(
            "declared output path must not be empty".to_owned(),
        ));
    }
    if raw.len() > MAX_PATH_BYTES {
        return Err(ActionCacheError::InvalidInput(format!(
            "declared output path `{raw}` exceeds {MAX_PATH_BYTES} bytes"
        )));
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(ActionCacheError::PathTraversal {
            path: raw.to_owned(),
            reason: "declared output path contains NUL or ASCII control characters".to_owned(),
        });
    }
    if raw.starts_with('/') {
        return Err(ActionCacheError::PathTraversal {
            path: raw.to_owned(),
            reason: "absolute declared output paths are forbidden".to_owned(),
        });
    }
    if raw.ends_with('/') {
        return Err(ActionCacheError::InvalidInput(format!(
            "declared output path `{raw}` must not end with `/`"
        )));
    }
    if raw.contains('\\') {
        return Err(ActionCacheError::PathTraversal {
            path: raw.to_owned(),
            reason: "backslashes (`\\`) are forbidden in declared output paths".to_owned(),
        });
    }

    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ActionCacheError::PathTraversal {
            path: raw.to_owned(),
            reason: "drive-qualified Windows output paths are forbidden".to_owned(),
        });
    }

    let mut is_glob = false;
    let mut static_prefix = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() {
            return Err(ActionCacheError::InvalidInput(format!(
                "declared output path `{raw}` contains an empty segment (`//`)"
            )));
        }
        if segment == "." || segment == ".." {
            return Err(ActionCacheError::PathTraversal {
                path: raw.to_owned(),
                reason: "dot segments (`.` and `..`) are forbidden in declared output paths"
                    .to_owned(),
            });
        }
        if segment.len() > MAX_SEGMENT_BYTES {
            return Err(ActionCacheError::InvalidInput(format!(
                "declared output segment `{segment}` exceeds {MAX_SEGMENT_BYTES} bytes"
            )));
        }
        if has_glob_meta(segment) {
            is_glob = true;
        } else if !is_glob {
            static_prefix.push(segment.to_owned());
        }
    }

    if is_glob {
        let glob = GlobBuilder::new(raw).literal_separator(true).build()?;
        Ok(OutputPattern::Glob {
            static_prefix,
            glob,
        })
    } else {
        let canonical = CanonicalPath::parse(raw)?;
        Ok(OutputPattern::Exact(canonical))
    }
}

struct CollectedOutput {
    path: CanonicalPath,
    bytes: Vec<u8>,
    mode: FileMode,
}

fn collect_workspace_outputs(
    workspace_root: &Path,
    patterns: &[OutputPattern],
) -> Result<Vec<CollectedOutput>, ActionCacheError> {
    if patterns.is_empty() {
        return Ok(Vec::new());
    }

    let root_meta = fs::metadata(workspace_root)
        .map_err(|err| ActionCacheError::io("stat action workspace root", workspace_root, err))?;
    if !root_meta.is_dir() {
        return Err(ActionCacheError::InvalidInput(format!(
            "workspace root `{}` is not a directory",
            workspace_root.display()
        )));
    }

    let mut exact_paths = Vec::new();
    let mut glob_prefixes: Vec<Vec<String>> = Vec::new();
    let mut glob_builder = GlobSetBuilder::new();
    let mut has_globs = false;

    for pattern in patterns {
        match pattern {
            OutputPattern::Exact(path) => exact_paths.push(path),
            OutputPattern::Glob {
                static_prefix,
                glob,
            } => {
                has_globs = true;
                glob_prefixes.push(static_prefix.clone());
                glob_builder.add(glob.clone());
            }
        }
    }

    let mut collected: BTreeMap<CanonicalPath, CollectedOutput> = BTreeMap::new();

    for exact in exact_paths {
        collect_exact_output(workspace_root, exact, &mut collected)?;
    }

    if has_globs {
        let glob_set = glob_builder.build()?;
        let walk_prefixes = minimize_walk_prefixes(glob_prefixes);
        for prefix in walk_prefixes {
            collect_glob_prefix(workspace_root, &prefix, &glob_set, &mut collected)?;
        }
    }

    Ok(collected.into_values().collect())
}

fn minimize_walk_prefixes(mut prefixes: Vec<Vec<String>>) -> Vec<Vec<String>> {
    prefixes.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    let mut minimal: Vec<Vec<String>> = Vec::new();
    for candidate in prefixes {
        let covered = minimal.iter().any(|existing| {
            existing.len() <= candidate.len() && candidate[..existing.len()] == existing[..]
        });
        if !covered {
            minimal.push(candidate);
        }
    }
    minimal
}

fn collect_exact_output(
    workspace_root: &Path,
    rel_path: &CanonicalPath,
    collected: &mut BTreeMap<CanonicalPath, CollectedOutput>,
) -> Result<(), ActionCacheError> {
    let mut curr = workspace_root.to_path_buf();
    let segments: Vec<&str> = rel_path.segments().collect();

    for (idx, seg) in segments.iter().enumerate() {
        curr.push(seg);
        let meta = match fs::symlink_metadata(&curr) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(ActionCacheError::io("stat declared output", &curr, err)),
        };

        let is_last = idx + 1 == segments.len();
        let ft = meta.file_type();
        if !is_last {
            if ft.is_symlink() {
                return Err(ActionCacheError::PathTraversal {
                    path: rel_path.to_string(),
                    reason: format!("intermediate directory `{}` is a symlink", curr.display()),
                });
            }
            if !ft.is_dir() {
                return Ok(());
            }
            continue;
        }

        if ft.is_dir() {
            walk_output_dir(workspace_root, &curr, None, collected)?;
        } else if ft.is_file() || ft.is_symlink() {
            let output = read_collected_entry(rel_path.clone(), &curr, &meta)?;
            collected.insert(rel_path.clone(), output);
        }
    }

    Ok(())
}

fn collect_glob_prefix(
    workspace_root: &Path,
    prefix: &[String],
    glob_set: &GlobSet,
    collected: &mut BTreeMap<CanonicalPath, CollectedOutput>,
) -> Result<(), ActionCacheError> {
    let mut walk_root = workspace_root.to_path_buf();
    for seg in prefix {
        walk_root.push(seg);
        let meta = match fs::symlink_metadata(&walk_root) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(ActionCacheError::io(
                    "stat glob prefix directory",
                    &walk_root,
                    err,
                ));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(ActionCacheError::PathTraversal {
                path: prefix.join("/"),
                reason: format!(
                    "glob prefix directory `{}` is a symlink",
                    walk_root.display()
                ),
            });
        }
        if !meta.file_type().is_dir() {
            return Ok(());
        }
    }

    walk_output_dir(workspace_root, &walk_root, Some(glob_set), collected)
}

fn walk_output_dir(
    workspace_root: &Path,
    walk_root: &Path,
    glob_set: Option<&GlobSet>,
    collected: &mut BTreeMap<CanonicalPath, CollectedOutput>,
) -> Result<(), ActionCacheError> {
    for entry_res in WalkDir::new(walk_root).follow_links(false).min_depth(1) {
        let entry = entry_res.map_err(|err| {
            let path = err.path().unwrap_or(walk_root).to_path_buf();
            ActionCacheError::io("walk workspace outputs", path, err.into())
        })?;
        let ft = entry.file_type();
        if !ft.is_file() && !ft.is_symlink() {
            continue;
        }
        let rel = entry_to_canonical_path(workspace_root, entry.path())?;
        if let Some(filter) = glob_set
            && !filter.is_match(rel.as_str())
        {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|err| ActionCacheError::io("stat output entry", entry.path(), err))?;
        let output = read_collected_entry(rel.clone(), entry.path(), &meta)?;
        collected.insert(rel, output);
    }

    Ok(())
}

fn entry_to_canonical_path(
    workspace_root: &Path,
    abs_path: &Path,
) -> Result<CanonicalPath, ActionCacheError> {
    let rel =
        abs_path
            .strip_prefix(workspace_root)
            .map_err(|_| ActionCacheError::PathTraversal {
                path: abs_path.display().to_string(),
                reason: "matched output escaped workspace root".to_owned(),
            })?;

    let mut joined = String::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                let seg = part.to_str().ok_or_else(|| {
                    ActionCacheError::InvalidInput(format!(
                        "output path `{}` contains non-UTF-8 segment",
                        rel.display()
                    ))
                })?;
                validate_segment(seg)?;
                if !joined.is_empty() {
                    joined.push('/');
                }
                joined.push_str(seg);
            }
            other => {
                return Err(ActionCacheError::PathTraversal {
                    path: rel.display().to_string(),
                    reason: format!("unexpected path component {other:?}"),
                });
            }
        }
    }

    Ok(CanonicalPath::parse(&joined)?)
}

fn read_collected_entry(
    rel_path: CanonicalPath,
    abs_path: &Path,
    meta: &fs::Metadata,
) -> Result<CollectedOutput, ActionCacheError> {
    if meta.file_type().is_symlink() {
        let target = fs::read_link(abs_path)
            .map_err(|err| ActionCacheError::io("read output symlink", abs_path, err))?;
        let target_str = target
            .to_str()
            .ok_or_else(|| ActionCacheError::PathTraversal {
                path: rel_path.to_string(),
                reason: "output symlink target is not valid UTF-8".to_owned(),
            })?;
        validate_symlink_target(&rel_path, target_str).map_err(|err| {
            ActionCacheError::PathTraversal {
                path: rel_path.to_string(),
                reason: err.to_string(),
            }
        })?;
        return Ok(CollectedOutput {
            path: rel_path,
            bytes: target_str.as_bytes().to_vec(),
            mode: FileMode::Symlink,
        });
    }

    let bytes = fs::read(abs_path)
        .map_err(|err| ActionCacheError::io("read output file", abs_path, err))?;
    let mode = detect_file_mode(meta);
    Ok(CollectedOutput {
        path: rel_path,
        bytes,
        mode,
    })
}

#[cfg(unix)]
fn detect_file_mode(meta: &fs::Metadata) -> FileMode {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o111 != 0 {
        FileMode::Executable
    } else {
        FileMode::Regular
    }
}

#[cfg(not(unix))]
fn detect_file_mode(_meta: &fs::Metadata) -> FileMode {
    FileMode::Regular
}

async fn verify_result_cas_objects(
    result: &ActionResult,
    cas: &dyn CasStore,
) -> Result<bool, ActionCacheError> {
    if result.artifact_tree.is_none() && !result.outputs.is_empty() {
        return Err(ActionCacheError::InvalidInput(
            "action result contains outputs without an artifact_tree".to_owned(),
        ));
    }

    let mut initial_ids = Vec::with_capacity(3 + result.outputs.len());
    initial_ids.push(ObjectId::Blob(result.stdout_blob));
    initial_ids.push(ObjectId::Blob(result.stderr_blob));
    if let Some(root_tree) = result.artifact_tree {
        initial_ids.push(ObjectId::Tree(root_tree));
    }
    for output in &result.outputs {
        initial_ids.push(ObjectId::Blob(output.blob));
    }

    if !cas.has_many(&initial_ids).await?.into_iter().all(|ok| ok) {
        return Ok(false);
    }

    if let Some(root_tree) = result.artifact_tree {
        return verify_tree_dag_exists(root_tree, cas).await;
    }

    Ok(true)
}

struct TreeTraversalFrame {
    tree_id: TreeId,
    parent_rel: Option<CanonicalPath>,
    ancestors: Vec<TreeId>,
}

async fn verify_tree_dag_exists(
    root_tree: TreeId,
    cas: &dyn CasStore,
) -> Result<bool, ActionCacheError> {
    let mut stack = vec![TreeTraversalFrame {
        tree_id: root_tree,
        parent_rel: None,
        ancestors: vec![root_tree],
    }];

    while let Some(frame) = stack.pop() {
        if !cas.has_object(&ObjectId::Tree(frame.tree_id)).await? {
            return Ok(false);
        }
        let tree = match cas.get_tree(&frame.tree_id).await {
            Ok(tree) => tree,
            Err(DvalinError::NotFound { .. }) => return Ok(false),
            Err(err) => return Err(err.into()),
        };

        let mut leaf_objects = Vec::new();
        for entry in tree.entries() {
            validate_segment(&entry.name)?;
            validate_entry_mode(entry)?;
            let rel_path = join_rel_path(frame.parent_rel.as_ref(), &entry.name)?;

            match entry.kind {
                EntryKind::Tree { id } => {
                    push_child_frame(&mut stack, &frame.ancestors, id, rel_path)?;
                }
                EntryKind::Blob { id, .. } => {
                    leaf_objects.push(ObjectId::Blob(id));
                }
                EntryKind::Symlink { target } => {
                    leaf_objects.push(ObjectId::Blob(target));
                }
            }
        }

        if !leaf_objects.is_empty() && !cas.has_many(&leaf_objects).await?.into_iter().all(|ok| ok)
        {
            return Ok(false);
        }
    }

    Ok(true)
}

struct HydratedLeaf {
    path: CanonicalPath,
    mode: FileMode,
    bytes: Vec<u8>,
}

fn validate_hydrated_tree_invariants(leaves: &[HydratedLeaf]) -> Result<(), ActionCacheError> {
    let mut all_paths = BTreeSet::new();
    let mut symlinks = Vec::new();

    for leaf in leaves {
        all_paths.insert(leaf.path.clone());
        let mut parent = leaf.path.parent();
        while let Some(dir) = parent {
            parent = dir.parent();
            all_paths.insert(dir);
        }
        if leaf.mode == FileMode::Symlink {
            let target_str = std::str::from_utf8(&leaf.bytes).map_err(|err| {
                ActionCacheError::PathTraversal {
                    path: leaf.path.to_string(),
                    reason: format!("symlink target is not valid UTF-8: {err}"),
                }
            })?;
            symlinks.push((&leaf.path, target_str));
        }
    }

    validate_tree_case_collisions(all_paths.iter()).map_err(|err| match err {
        DvalinError::InvalidPath { path, reason } => {
            ActionCacheError::PathTraversal { path, reason }
        }
        other => ActionCacheError::Core(other),
    })?;

    validate_symlink_chains(symlinks).map_err(|err| match err {
        DvalinError::InvalidPath { path, reason } => {
            ActionCacheError::PathTraversal { path, reason }
        }
        other => ActionCacheError::Core(other),
    })?;

    Ok(())
}

async fn collect_hydration_leaves(
    root_tree: TreeId,
    cas: &dyn CasStore,
) -> Result<Vec<HydratedLeaf>, ActionCacheError> {
    let mut leaves = Vec::new();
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
            let rel_path = join_rel_path(frame.parent_rel.as_ref(), &entry.name)?;

            match entry.kind {
                EntryKind::Tree { id } => {
                    push_child_frame(&mut stack, &frame.ancestors, id, rel_path)?;
                }
                EntryKind::Blob { id, size } => {
                    let bytes = cas.get_blob(&id).await?;
                    let actual_size = u64::try_from(bytes.len()).map_err(|_| {
                        ActionCacheError::InvalidInput("blob length exceeds u64::MAX".to_owned())
                    })?;
                    if actual_size != size {
                        return Err(ActionCacheError::InvalidInput(format!(
                            "artifact `{rel_path}` size mismatch: tree recorded {size} bytes, CAS returned {actual_size}"
                        )));
                    }
                    leaves.push(HydratedLeaf {
                        path: rel_path,
                        mode: entry.mode,
                        bytes,
                    });
                }
                EntryKind::Symlink { target } => {
                    let bytes = cas.get_blob(&target).await?;
                    let target_str = std::str::from_utf8(&bytes).map_err(|err| {
                        ActionCacheError::PathTraversal {
                            path: rel_path.to_string(),
                            reason: format!("symlink target is not valid UTF-8: {err}"),
                        }
                    })?;
                    validate_symlink_target(&rel_path, target_str).map_err(|err| {
                        ActionCacheError::PathTraversal {
                            path: rel_path.to_string(),
                            reason: err.to_string(),
                        }
                    })?;
                    leaves.push(HydratedLeaf {
                        path: rel_path,
                        mode: FileMode::Symlink,
                        bytes,
                    });
                }
            }
        }
    }

    leaves.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(leaves)
}

fn materialize_hydrated_leaves(
    workspace_root: &Path,
    tmp_dir: &Path,
    leaves: &[HydratedLeaf],
) -> Result<HydrationStats, ActionCacheError> {
    fs::create_dir_all(workspace_root)
        .map_err(|err| ActionCacheError::io("create workspace root", workspace_root, err))?;

    let mut stats = HydrationStats::default();

    for leaf in leaves {
        if let Some(parent_rel) = leaf.path.parent() {
            ensure_safe_dir_tree(workspace_root, &parent_rel)?;
        }

        let abs_path = workspace_root.join(leaf.path.as_str());
        let parent_dir = abs_path.parent().unwrap_or(workspace_root);

        match leaf.mode {
            FileMode::Regular | FileMode::Executable => {
                write_hydrated_file_atomic(parent_dir, &abs_path, &leaf.bytes, leaf.mode)?;
            }
            FileMode::Symlink => {
                let target_str = std::str::from_utf8(&leaf.bytes).map_err(|err| {
                    ActionCacheError::PathTraversal {
                        path: leaf.path.to_string(),
                        reason: format!("symlink target is not valid UTF-8: {err}"),
                    }
                })?;
                validate_symlink_target(&leaf.path, target_str).map_err(|err| {
                    ActionCacheError::PathTraversal {
                        path: leaf.path.to_string(),
                        reason: err.to_string(),
                    }
                })?;
                write_hydrated_symlink_atomic(parent_dir, &abs_path, target_str)?;
            }
            FileMode::Directory => {
                return Err(ActionCacheError::InvalidInput(format!(
                    "unexpected directory mode for leaf `{}`",
                    leaf.path
                )));
            }
        }

        stats.files = stats.files.saturating_add(1);
        let len = u64::try_from(leaf.bytes.len()).map_err(|_| {
            ActionCacheError::InvalidInput("hydrated artifact length exceeds u64::MAX".to_owned())
        })?;
        stats.bytes = stats.bytes.saturating_add(len);
    }

    let _ = tmp_dir;
    Ok(stats)
}

fn ensure_safe_dir_tree(
    workspace_root: &Path,
    rel_dir: &CanonicalPath,
) -> Result<(), ActionCacheError> {
    let mut curr = workspace_root.to_path_buf();
    for seg in rel_dir.segments() {
        curr.push(seg);
        match fs::symlink_metadata(&curr) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ActionCacheError::PathTraversal {
                        path: rel_dir.to_string(),
                        reason: format!(
                            "cannot hydrate through existing symlink directory `{}`",
                            curr.display()
                        ),
                    });
                }
                if !meta.is_dir() {
                    return Err(ActionCacheError::Io {
                        operation: "create hydrated parent directory",
                        path: curr,
                        source: std::io::Error::new(
                            ErrorKind::AlreadyExists,
                            "non-directory file blocks hydrated parent path",
                        ),
                    });
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => match fs::create_dir(&curr) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&curr).map_err(|stat_err| {
                        ActionCacheError::io("stat hydrated parent dir", &curr, stat_err)
                    })?;
                    if meta.file_type().is_symlink() {
                        return Err(ActionCacheError::PathTraversal {
                            path: rel_dir.to_string(),
                            reason: format!(
                                "cannot hydrate through existing symlink directory `{}`",
                                curr.display()
                            ),
                        });
                    }
                    if !meta.is_dir() {
                        return Err(ActionCacheError::io(
                            "create hydrated parent dir",
                            &curr,
                            create_err,
                        ));
                    }
                }
                Err(create_err) => {
                    return Err(ActionCacheError::io(
                        "create hydrated parent dir",
                        &curr,
                        create_err,
                    ));
                }
            },
            Err(err) => {
                return Err(ActionCacheError::io("stat hydrated parent dir", &curr, err));
            }
        }
    }
    Ok(())
}

fn write_bytes_atomic(
    tmp_dir: &Path,
    final_path: &Path,
    bytes: &[u8],
) -> Result<(), ActionCacheError> {
    if let Some(parent) = final_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| ActionCacheError::io("create action shard dir", parent, err))?;
    }
    fs::create_dir_all(tmp_dir)
        .map_err(|err| ActionCacheError::io("create action tmp dir", tmp_dir, err))?;

    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = tmp_dir.join(format!("action.{}.{seq}.tmp", std::process::id()));
    let mut cleanup = TempFileCleanup::new(tmp_path.clone());

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| ActionCacheError::io("create temp action result", &tmp_path, err))?;
    file.write_all(bytes)
        .map_err(|err| ActionCacheError::io("write temp action result", &tmp_path, err))?;
    file.flush()
        .map_err(|err| ActionCacheError::io("flush temp action result", &tmp_path, err))?;
    file.sync_all()
        .map_err(|err| ActionCacheError::io("sync temp action result", &tmp_path, err))?;
    drop(file);

    fs::rename(&tmp_path, final_path)
        .map_err(|err| ActionCacheError::io("publish action result", final_path, err))?;
    cleanup.disarm();
    Ok(())
}

fn write_hydrated_file_atomic(
    parent_dir: &Path,
    abs_path: &Path,
    bytes: &[u8],
    mode: FileMode,
) -> Result<(), ActionCacheError> {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent_dir.join(format!(".dvalin-hydrate.{}.{seq}.tmp", std::process::id()));
    let mut cleanup = TempFileCleanup::new(tmp_path.clone());

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| ActionCacheError::io("create temp hydrated artifact", &tmp_path, err))?;
    file.write_all(bytes)
        .map_err(|err| ActionCacheError::io("write hydrated artifact", &tmp_path, err))?;
    set_hydrated_permissions(&file, mode, &tmp_path)?;
    file.flush()
        .map_err(|err| ActionCacheError::io("flush hydrated artifact", &tmp_path, err))?;
    drop(file);

    fs::rename(&tmp_path, abs_path)
        .map_err(|err| ActionCacheError::io("publish hydrated artifact", abs_path, err))?;
    cleanup.disarm();
    Ok(())
}

#[cfg(unix)]
fn set_hydrated_permissions(
    file: &File,
    mode: FileMode,
    path: &Path,
) -> Result<(), ActionCacheError> {
    use std::os::unix::fs::PermissionsExt;
    let bits = match mode {
        FileMode::Regular => 0o644,
        FileMode::Executable | FileMode::Directory => 0o755,
        FileMode::Symlink => 0o777,
    };
    file.set_permissions(fs::Permissions::from_mode(bits))
        .map_err(|err| ActionCacheError::io("set hydrated artifact permissions", path, err))
}

#[cfg(not(unix))]
fn set_hydrated_permissions(
    _file: &File,
    _mode: FileMode,
    _path: &Path,
) -> Result<(), ActionCacheError> {
    Ok(())
}

#[cfg(unix)]
fn write_hydrated_symlink_atomic(
    parent_dir: &Path,
    abs_path: &Path,
    target: &str,
) -> Result<(), ActionCacheError> {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent_dir.join(format!(".dvalin-hydrate.{}.{seq}.tmp", std::process::id()));
    let mut cleanup = TempFileCleanup::new(tmp_path.clone());

    std::os::unix::fs::symlink(target, &tmp_path)
        .map_err(|err| ActionCacheError::io("create temp hydrated symlink", &tmp_path, err))?;
    fs::rename(&tmp_path, abs_path)
        .map_err(|err| ActionCacheError::io("publish hydrated symlink", abs_path, err))?;
    cleanup.disarm();
    Ok(())
}

#[cfg(not(unix))]
fn write_hydrated_symlink_atomic(
    _parent_dir: &Path,
    abs_path: &Path,
    _target: &str,
) -> Result<(), ActionCacheError> {
    Err(ActionCacheError::Io {
        operation: "create hydrated symlink",
        path: abs_path.to_path_buf(),
        source: std::io::Error::new(
            ErrorKind::Unsupported,
            "symbolic links are unsupported on this platform",
        ),
    })
}

struct TempFileCleanup {
    path: PathBuf,
    armed: bool,
}

impl TempFileCleanup {
    const fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn join_rel_path(
    parent: Option<&CanonicalPath>,
    segment: &str,
) -> Result<CanonicalPath, ActionCacheError> {
    match parent {
        Some(base) => Ok(base.join_segment(segment)?),
        None => Ok(CanonicalPath::parse(segment)?),
    }
}

fn validate_entry_mode(entry: &dvalin_core::TreeEntry) -> Result<(), ActionCacheError> {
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

fn push_child_frame(
    stack: &mut Vec<TreeTraversalFrame>,
    ancestors: &[TreeId],
    child_id: TreeId,
    rel_path: CanonicalPath,
) -> Result<(), ActionCacheError> {
    if ancestors.len() >= MAX_TREE_DEPTH {
        return Err(DvalinError::InvalidTree(format!(
            "tree depth exceeds {MAX_TREE_DEPTH} at `{rel_path}`"
        ))
        .into());
    }
    if ancestors.contains(&child_id) {
        return Err(DvalinError::InvalidTree(format!(
            "cycle detected in tree at `{rel_path}` ({child_id})"
        ))
        .into());
    }
    let mut child_ancestors = Vec::with_capacity(ancestors.len() + 1);
    child_ancestors.extend_from_slice(ancestors);
    child_ancestors.push(child_id);
    stack.push(TreeTraversalFrame {
        tree_id: child_id,
        parent_rel: Some(rel_path),
        ancestors: child_ancestors,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn action_key_mixes_importer_dep_digest_and_env_layer_keys() -> TestResult {
        let merkle = BlobId::hash_bytes(b"src");
        let base = ActionKeyInput::new("//pkg:a", merkle, "tc-v1", ["pnpm", "test"]);
        let key_none = base.compute_key()?;

        let d1 = BlobId::hash_bytes(b"dep-v1");
        let d2 = BlobId::hash_bytes(b"dep-v2");
        let key_dep1 = base
            .clone()
            .with_importer_dep_digest(Some(d1))
            .compute_key()?;
        let key_dep2 = base
            .clone()
            .with_importer_dep_digest(Some(d2))
            .compute_key()?;
        assert_ne!(key_none, key_dep1);
        assert_ne!(key_dep1, key_dep2);

        let l1 = BlobId::hash_bytes(b"layer-1");
        let l2 = BlobId::hash_bytes(b"layer-2");
        let key_layers_a = base
            .clone()
            .with_env_layer_keys([("js", l1), ("py", l2)])
            .compute_key()?;
        let key_layers_b = base
            .with_env_layer_keys([("py", l2), ("js", l1)])
            .compute_key()?;
        assert_eq!(key_layers_a, key_layers_b);
        assert_ne!(key_none, key_layers_a);

        Ok(())
    }
}
