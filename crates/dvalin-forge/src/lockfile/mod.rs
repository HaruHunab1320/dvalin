//! Pluggable dependency lockfile analysis (`LockfileAnalyzer`) for per-package CI pruning.
//!
//! Built-in analyzers resolve per-importer dependency subgraphs for `pnpm` (`v6`/`v9`),
//! `cargo` (`Cargo.lock` `v3`/`v4`), `npm` (`package-lock.json` `v2`/`v3`), `uv` (`uv.lock`),
//! and a fail-closed whole-file `BLAKE3` `generic` fallback.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use dvalin_core::BlobId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::graph::LockfileKind;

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

/// Whole-file `BLAKE3` analyzer used for [`LockfileKind::Generic`].
#[derive(Copy, Clone, Debug, Default)]
pub struct GenericLockfileAnalyzer;

impl LockfileAnalyzer for GenericLockfileAnalyzer {
    fn kind(&self) -> LockfileKind {
        LockfileKind::Generic
    }

    fn analyze_importers(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<LockfileDigestMap, LockfileError> {
        Ok(LockfileDigestMap::whole_file(BlobId::hash_bytes(bytes)))
    }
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
