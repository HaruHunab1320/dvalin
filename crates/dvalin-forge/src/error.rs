//! Structured error types for `dvalin-forge`.

use dvalin_core::DvalinError;
use thiserror::Error;

use crate::action_cache::ActionCacheError;
use crate::bisect::BisectError;
use crate::dispatcher::DispatcherError;
use crate::env_layer::EnvLayerError;
use crate::hooks::HookError;
use crate::lockfile::LockfileError;
use crate::queue::QueueError;
use crate::sandbox::WorkerError;

/// Canonical result alias for Forge target graph, pruning, caching, and worker operations.
pub type Result<T> = std::result::Result<T, ForgeError>;

/// Errors returned by CI target graph parsing, Merkle pruning, action caching, or workers.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ForgeError {
    /// Target graph configuration is invalid.
    #[error("invalid target graph: {0}")]
    InvalidGraph(String),

    /// Failed to parse a `dvalin.toml` manifest.
    #[error("failed to parse forge configuration: {0}")]
    TomlParse(#[from] toml::de::Error),

    /// Target name violated naming constraints.
    #[error("invalid target name `{name}`: {reason}")]
    InvalidTargetName {
        /// Supplied target identifier.
        name: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// Target definition violated semantic invariants (e.g., empty command or zero timeout).
    #[error("invalid configuration for target `{target}`: {reason}")]
    InvalidTarget {
        /// Target identifier.
        target: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// Target declared a dependency on an unknown target.
    #[error("target `{target}` depends on unknown target `{dependency}`")]
    MissingDependency {
        /// Target declaring the dependency.
        target: String,
        /// Missing dependency target name.
        dependency: String,
    },

    /// Dependency graph contains a cycle.
    #[error("dependency cycle detected: {}", .cycle.join(" -> "))]
    DependencyCycle {
        /// Ordered cycle chain repeating the starting target at the end.
        cycle: Vec<String>,
    },

    /// Target source or output glob pattern failed compilation.
    #[error("invalid glob `{pattern}` in target `{target}`: {source}")]
    InvalidGlob {
        /// Target owning the invalid glob pattern.
        target: String,
        /// Raw glob pattern string.
        pattern: String,
        /// Underlying `globset` compilation error.
        #[source]
        source: globset::Error,
    },

    /// Repository path normalization or canonical validation failed.
    #[error("invalid path `{path}`: {reason}")]
    InvalidPath {
        /// Supplied raw path string.
        path: String,
        /// Validation failure explanation.
        reason: String,
    },

    /// Referenced target does not exist in the [`TargetGraph`](crate::graph::TargetGraph).
    #[error("unknown target `{0}`")]
    UnknownTarget(String),

    /// Merkle diffing or affected-target pruning failed.
    #[error("merkle prune error: {0}")]
    MerklePrune(String),

    /// Underlying filesystem I/O failure.
    #[error("forge I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Propagated core domain, path, or Merkle tree error.
    #[error(transparent)]
    Core(#[from] DvalinError),

    /// Action cache lookup, recording, or artifact hydration error.
    #[error(transparent)]
    ActionCache(#[from] ActionCacheError),

    /// Sandbox execution or warm worker pool error.
    #[error(transparent)]
    Worker(#[from] WorkerError),

    /// Automated bisection or compensating revert error.
    #[error(transparent)]
    Bisect(Box<BisectError>),

    /// Optimistic land queue or batch execution error.
    #[error(transparent)]
    Queue(Box<QueueError>),

    /// Agent integration hook dispatch or validation error.
    #[error(transparent)]
    Hook(#[from] HookError),

    /// Worker coordinator dispatch, queue polling, or CAS synchronization error.
    #[error(transparent)]
    Dispatcher(Box<DispatcherError>),

    /// Dependency lockfile analysis error.
    #[error(transparent)]
    Lockfile(#[from] LockfileError),

    /// Shared environment layer caching or hydration error.
    #[error(transparent)]
    EnvLayer(Box<EnvLayerError>),
}

impl From<EnvLayerError> for ForgeError {
    fn from(err: EnvLayerError) -> Self {
        Self::EnvLayer(Box::new(err))
    }
}

impl From<BisectError> for ForgeError {
    fn from(err: BisectError) -> Self {
        Self::Bisect(Box::new(err))
    }
}

impl From<QueueError> for ForgeError {
    fn from(err: QueueError) -> Self {
        Self::Queue(Box::new(err))
    }
}
