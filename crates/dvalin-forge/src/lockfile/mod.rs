//! Pluggable dependency lockfile analysis (`LockfileAnalyzer`) for per-package CI pruning.
//!
//! Built-in analyzers resolve per-importer dependency subgraphs for `pnpm` (`v6`/`v9`),
//! `cargo` (`Cargo.lock` `v3`/`v4`), `npm` (`package-lock.json` `v2`/`v3`), `uv` (`uv.lock` `v1`),
//! and a fail-closed whole-file `BLAKE3` `generic` fallback.

pub mod cargo_lock;
pub mod generic;
pub mod npm;
pub mod pnpm;
pub mod uv;
pub mod yaml_subset;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use dvalin_core::BlobId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::graph::LockfileKind;

pub use cargo_lock::CargoLockfileAnalyzer;
pub use generic::GenericLockfileAnalyzer;
pub use npm::NpmLockfileAnalyzer;
pub use pnpm::PnpmLockfileAnalyzer;
pub use uv::UvLockfileAnalyzer;
pub use yaml_subset::{MAX_YAML_DEPTH, MAX_YAML_NODES, YamlDocument, YamlValue};

/// Domain separation prefix mixed into per-importer lockfile dependency digests.
pub const LOCKFILE_IMPORTER_DOMAIN: &[u8] = b"dvalin:forge:lockfile:importer:v1\0";

/// Structured errors returned by [`LockfileAnalyzer`] and [`LockfileRegistry`].
///
/// Every error is fail-closed: callers (`AffectedPruner`, `ActionCache`) must treat any
/// analysis error as invalidating all targets bound to the lockfile rather than risking a false hit.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockfileError {
    /// Lockfile payload uses an unsupported or unknown schema version.
    #[error("unsupported {kind} lockfile version `{version}`")]
    UnsupportedVersion {
        /// Lockfile analyzer kind.
        kind: LockfileKind,
        /// Observed schema/format version string.
        version: String,
    },

    /// Lockfile payload could not be parsed cleanly.
    #[error("failed to parse {kind} lockfile: {reason}")]
    Parse {
        /// Lockfile analyzer kind.
        kind: LockfileKind,
        /// Parse failure diagnostic.
        reason: String,
    },

    /// Target declared a lockfile importer not found in the resolved lockfile.
    #[error("importer `{importer}` missing from {kind} lockfile")]
    MissingImporter {
        /// Lockfile analyzer kind.
        kind: LockfileKind,
        /// Requested importer path or package name.
        importer: String,
    },

    /// Lockfile exceeded configured `max_bytes` size limit.
    #[error("lockfile `{path}` exceeds max_bytes limit ({actual_bytes} > {max_bytes} bytes)")]
    SizeLimitExceeded {
        /// Repository-relative lockfile path.
        path: String,
        /// Actual uncompressed lockfile size in bytes.
        actual_bytes: usize,
        /// Configured `max_bytes` ceiling.
        max_bytes: usize,
    },

    /// Invalid analyzer configuration or missing built-in analyzer.
    #[error("invalid lockfile analyzer input: {0}")]
    InvalidInput(String),
}

/// Deterministic whole-file and per-importer dependency digests computed for a lockfile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockfileDigestMap {
    /// Whole-file `BLAKE3` digest of the raw lockfile bytes.
    pub file_digest: BlobId,
    /// `true` when the analyzer only tracks whole-file digests (`LockfileKind::Generic`).
    pub whole_file_only: bool,
    /// Mapping from importer identifier (package path or workspace crate name) to transitive digest.
    pub importers: BTreeMap<String, BlobId>,
}

impl LockfileDigestMap {
    /// Constructs a whole-file-only digest map covering every importer with `file_digest`.
    #[must_use]
    pub const fn whole_file(file_digest: BlobId) -> Self {
        Self {
            file_digest,
            whole_file_only: true,
            importers: BTreeMap::new(),
        }
    }

    /// Constructs a per-importer digest map with `file_digest` and resolved importer digests.
    #[must_use]
    pub const fn with_importers(file_digest: BlobId, importers: BTreeMap<String, BlobId>) -> Self {
        Self {
            file_digest,
            whole_file_only: false,
            importers,
        }
    }

    /// Looks up the dependency digest for `importer` under `kind`, failing closed if an
    /// importer-aware lockfile omits `importer`.
    ///
    /// # Errors
    ///
    /// Returns [`LockfileError::MissingImporter`] when `whole_file_only` is `false` and `importer`
    /// is absent from `self.importers`.
    pub fn digest_for(
        &self,
        kind: LockfileKind,
        importer: &str,
    ) -> std::result::Result<BlobId, LockfileError> {
        if self.whole_file_only {
            return Ok(self.file_digest);
        }
        self.importers
            .get(importer)
            .copied()
            .ok_or_else(|| LockfileError::MissingImporter {
                kind,
                importer: importer.to_owned(),
            })
    }
}

/// Pluggable lockfile analyzer extracting per-package transitive dependency digests.
pub trait LockfileAnalyzer: Send + Sync {
    /// Ecosystem lockfile format handled by this analyzer.
    fn kind(&self) -> LockfileKind;

    /// Parses `bytes` and computes deterministic per-importer dependency subgraph digests.
    ///
    /// Implementations must fail closed (`Err(LockfileError)`) on malformed input, unsupported
    /// schema versions, or unresolved non-workspace dependency edges.
    ///
    /// # Errors
    ///
    /// Returns [`LockfileError`] if `bytes` cannot be validated cleanly.
    fn analyze_importers(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<LockfileDigestMap, LockfileError>;
}

/// Registry mapping [`LockfileKind`] values to concrete [`LockfileAnalyzer`] instances.
#[derive(Clone)]
pub struct LockfileRegistry {
    analyzers: BTreeMap<LockfileKind, Arc<dyn LockfileAnalyzer>>,
}

impl fmt::Debug for LockfileRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockfileRegistry")
            .field("kinds", &self.analyzers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for LockfileRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl LockfileRegistry {
    /// Constructs a registry populated with all built-in analyzers.
    #[must_use]
    pub fn new() -> Self {
        let mut registry = Self {
            analyzers: BTreeMap::new(),
        };
        registry.register(Arc::new(PnpmLockfileAnalyzer));
        registry.register(Arc::new(CargoLockfileAnalyzer));
        registry.register(Arc::new(NpmLockfileAnalyzer));
        registry.register(Arc::new(UvLockfileAnalyzer));
        registry.register(Arc::new(GenericLockfileAnalyzer));
        registry
    }

    /// Registers (or replaces) the analyzer handling `analyzer.kind()`.
    pub fn register(&mut self, analyzer: Arc<dyn LockfileAnalyzer>) {
        self.analyzers.insert(analyzer.kind(), analyzer);
    }

    /// Looks up the registered analyzer for `kind`.
    #[must_use]
    pub fn get(&self, kind: LockfileKind) -> Option<&Arc<dyn LockfileAnalyzer>> {
        self.analyzers.get(&kind)
    }

    /// Analyzes `bytes` using the analyzer registered for `kind`, enforcing `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`LockfileError::SizeLimitExceeded`] if `bytes.len() > max_bytes`,
    /// [`LockfileError::InvalidInput`] if no analyzer is registered for `kind`, or propagates
    /// [`LockfileError`] from [`LockfileAnalyzer::analyze_importers`].
    pub fn analyze(
        &self,
        kind: LockfileKind,
        bytes: &[u8],
        max_bytes: usize,
        path_label: &str,
    ) -> std::result::Result<LockfileDigestMap, LockfileError> {
        if bytes.len() > max_bytes {
            return Err(LockfileError::SizeLimitExceeded {
                path: path_label.to_owned(),
                actual_bytes: bytes.len(),
                max_bytes,
            });
        }
        let analyzer = self.get(kind).ok_or_else(|| {
            LockfileError::InvalidInput(format!("no lockfile analyzer registered for `{kind}`"))
        })?;
        analyzer.analyze_importers(bytes)
    }
}

/// Computes the raw `BLAKE3` digest of `bytes`.
#[must_use]
pub fn digest_bytes(bytes: &[u8]) -> BlobId {
    BlobId::hash_bytes(bytes)
}

/// Computes a deterministic domain-separated `BLAKE3` digest for a resolved importer dependency
/// closure payload using [`LOCKFILE_IMPORTER_DOMAIN`].
#[must_use]
pub fn compute_importer_digest(kind: LockfileKind, importer: &str, payload: &[u8]) -> BlobId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LOCKFILE_IMPORTER_DOMAIN);
    let kind_str = kind.to_string();
    update_len_prefixed(&mut hasher, kind_str.as_bytes());
    update_len_prefixed(&mut hasher, importer.as_bytes());
    update_len_prefixed(&mut hasher, payload);
    BlobId::from_bytes(*hasher.finalize().as_bytes())
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
}

#[derive(Default)]
pub(crate) struct CanonicalEncoder {
    buf: Vec<u8>,
}

impl CanonicalEncoder {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn clear(&mut self) {
        self.buf.clear();
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn push_tag(&mut self, tag: u8) {
        self.buf.push(tag);
    }

    pub(crate) fn push_bool(&mut self, val: bool) {
        self.buf.push(u8::from(val));
    }

    pub(crate) fn push_u64(&mut self, val: u64) {
        self.buf.extend_from_slice(&val.to_be_bytes());
    }

    pub(crate) fn push_usize(&mut self, val: usize) {
        let count = u64::try_from(val).unwrap_or(u64::MAX);
        self.push_u64(count);
    }

    pub(crate) fn push_bytes(&mut self, bytes: &[u8]) {
        self.push_usize(bytes.len());
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    pub(crate) fn push_opt_str(&mut self, s: Option<&str>) {
        match s {
            None => self.push_tag(0x00),
            Some(inner) => {
                self.push_tag(0x01);
                self.push_str(inner);
            }
        }
    }

    pub(crate) fn push_yaml_value(&mut self, val: &YamlValue) {
        match val {
            YamlValue::Null => self.push_tag(0x00),
            YamlValue::Bool(b) => {
                self.push_tag(0x01);
                self.push_bool(*b);
            }
            YamlValue::Int(i) => {
                self.push_tag(0x02);
                self.buf.extend_from_slice(&i.to_be_bytes());
            }
            YamlValue::String(s) => {
                self.push_tag(0x03);
                self.push_str(s);
            }
            YamlValue::Seq(items) => {
                self.push_tag(0x04);
                self.push_usize(items.len());
                for item in items {
                    self.push_yaml_value(item);
                }
            }
            YamlValue::Map(map) => {
                self.push_tag(0x05);
                self.push_usize(map.len());
                for (k, v) in map {
                    self.push_str(k);
                    self.push_yaml_value(v);
                }
            }
        }
    }

    pub(crate) fn push_json_value(&mut self, val: &serde_json::Value) {
        match val {
            serde_json::Value::Null => self.push_tag(0x00),
            serde_json::Value::Bool(b) => {
                self.push_tag(0x01);
                self.push_bool(*b);
            }
            serde_json::Value::Number(n) => {
                self.push_tag(0x02);
                self.push_str(&n.to_string());
            }
            serde_json::Value::String(s) => {
                self.push_tag(0x03);
                self.push_str(s);
            }
            serde_json::Value::Array(arr) => {
                self.push_tag(0x04);
                self.push_usize(arr.len());
                for item in arr {
                    self.push_json_value(item);
                }
            }
            serde_json::Value::Object(obj) => {
                self.push_tag(0x05);
                let sorted: BTreeMap<&str, &serde_json::Value> =
                    obj.iter().map(|(k, v)| (k.as_str(), v)).collect();
                self.push_usize(sorted.len());
                for (k, v) in sorted {
                    self.push_str(k);
                    self.push_json_value(v);
                }
            }
        }
    }

    pub(crate) fn push_toml_value(&mut self, val: &toml::Value) {
        match val {
            toml::Value::String(s) => {
                self.push_tag(0x01);
                self.push_str(s);
            }
            toml::Value::Integer(i) => {
                self.push_tag(0x02);
                self.buf.extend_from_slice(&i.to_be_bytes());
            }
            toml::Value::Float(f) => {
                self.push_tag(0x03);
                self.buf.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            toml::Value::Boolean(b) => {
                self.push_tag(0x04);
                self.push_bool(*b);
            }
            toml::Value::Datetime(dt) => {
                self.push_tag(0x05);
                self.push_str(&dt.to_string());
            }
            toml::Value::Array(arr) => {
                self.push_tag(0x06);
                self.push_usize(arr.len());
                for item in arr {
                    self.push_toml_value(item);
                }
            }
            toml::Value::Table(tbl) => {
                self.push_tag(0x07);
                self.push_usize(tbl.len());
                for (k, v) in tbl {
                    self.push_str(k);
                    self.push_toml_value(v);
                }
            }
        }
    }
}

pub(crate) fn normalize_importer_path(
    kind: LockfileKind,
    raw: &str,
) -> std::result::Result<String, LockfileError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || trimmed == "./"
    {
        return Err(LockfileError::Parse {
            kind,
            reason: format!("invalid importer path `{raw}`"),
        });
    }
    if trimmed == "." {
        return Ok(".".to_owned());
    }
    let normalized = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let normalized = normalized.trim_end_matches('/');
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.contains("//")
        || normalized.contains('\\')
        || normalized.split('/').any(|seg| seg == "..")
    {
        return Err(LockfileError::Parse {
            kind,
            reason: format!("invalid importer path `{raw}`"),
        });
    }
    Ok(normalized.to_owned())
}
