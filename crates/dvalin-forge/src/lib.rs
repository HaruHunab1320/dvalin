//! VCS-native Merkle-cached CI engine (The Forge) for Dvalin.

pub mod action_cache;
pub mod bisect;
pub mod error;
pub mod graph;
pub mod hooks;
pub mod prune;
pub mod queue;
pub mod sandbox;
pub mod worker;

pub use action_cache::{
    ActionCache, ActionCacheError, ActionCacheStats, ActionKey, ActionKeyInput, ActionResult,
    ArchivedArtifact, ExecutionRecord, HydrationStats,
};
pub use error::{ForgeError, Result};
pub use graph::{
    DEFAULT_CONFIG_PATH, ForgeConfig, ForgeMetadata, TargetConfig, TargetGraph, TargetSpec,
    TargetTier, default_toolchain_hash, normalize_repo_path, validate_target_name,
};
pub use prune::{AffectedPruner, PrunePlan, compute_target_digest, hash_to_blob_id};
pub use sandbox::{
    CancelController, CancelToken, SandboxCommandSpec, SandboxConfig, SandboxIsolation,
    SandboxOutput, SandboxRunner, WorkerError,
};
pub use worker::{
    BatchHandle, WarmWorkerPool, WorkerEvent, WorkerJob, WorkerJobResult, WorkerPoolConfig,
};
