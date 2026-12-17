//! VCS-native Merkle-cached CI engine (The Forge) for Dvalin.

pub mod action_cache;
pub mod bisect;
pub mod dispatcher;
pub mod env_layer;
pub mod error;
pub mod graph;
pub mod hooks;
pub mod lockfile;
pub mod prune;
pub mod queue;
pub mod sandbox;
pub mod worker;

pub use action_cache::{
    ActionCache, ActionCacheError, ActionCacheStats, ActionKey, ActionKeyInput, ActionResult,
    ArchivedArtifact, CacheTrustTier, ExecutionRecord, HydrationStats,
};
pub use bisect::{
    BatchCommit, BisectEngine, BisectError, BisectReport, BisectRequest, BisectStep,
    CasObjectLookup, RevertOutcome, RevertPlan,
};
pub use dispatcher::{
    CoordinatorClient, CoordinatorClientConfig, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_JOB_LEASE_SECS,
    DEFAULT_OPERATOR_ENV_CEILING, DEFAULT_WORKER_POLL_INTERVAL, DispatchSource, DispatcherError,
    JobDispatchReport, LocalFileQueue, WorkerDispatcher, WorkerDispatcherConfig,
    filter_safe_host_env, is_dangerous_env_key, load_token_from_file, parse_token_material,
    sanitize_env_ceiling,
};
pub use env_layer::{
    DEFAULT_MAX_ENV_LAYER_BYTES, ENV_LAYER_DOMAIN_PREFIX, EnvLayerCache, EnvLayerCacheConfig,
    EnvLayerError, EnvLayerHydrationStats, EnvLayerKey,
};
pub use error::{ForgeError, Result};
pub use graph::{
    DEFAULT_CONFIG_PATH, DEFAULT_LOCKFILE_MAX_BYTES, EnvLayerConfig, EnvLayerMode, EnvLayerSpec,
    ForgeConfig, ForgeMetadata, LockfileConfig, LockfileKind, LockfileSpec, TargetConfig,
    TargetGraph, TargetLockfileBinding, TargetSpec, TargetTier, default_toolchain_hash,
    normalize_repo_path, validate_target_name,
};
pub use hooks::{
    ConflictFileDiff, ConflictHookPayload, ConflictHookResponse, ConflictResolutionDecision,
    DEFAULT_HOOK_MAX_RETRIES, DEFAULT_HOOK_RETRY_BACKOFF, DEFAULT_HOOK_TIMEOUT,
    DEFAULT_MAX_HOOK_RESPONSE_BYTES, FailureTriageHookPayload, FailureTriageHookResponse,
    FallbackDisposition, HOOK_SCHEMA_VERSION, HookDispatcher, HookError, HookKind, HookOutcome,
    HookPolicy, HookTransport, MAX_HOOK_RESPONSE_BYTES, MAX_HOOK_RETRIES,
    PAYLOAD_FILE_ARG_PLACEHOLDER, PAYLOAD_FILE_ENV_VAR, ProposedFilePatch, TriageDisposition,
};
pub use lockfile::{
    CargoLockfileAnalyzer, GenericLockfileAnalyzer, LOCKFILE_IMPORTER_DOMAIN, LockfileAnalyzer,
    LockfileDigestMap, LockfileError, LockfileRegistry, MAX_YAML_DEPTH, MAX_YAML_NODES,
    NpmLockfileAnalyzer, PnpmLockfileAnalyzer, UvLockfileAnalyzer, YamlDocument, YamlValue,
    compute_importer_digest, digest_bytes,
};
pub use prune::{AffectedPruner, PrunePlan, compute_target_digest, hash_to_blob_id};
pub use queue::{
    BatchOutcome, BatchStatus, CandidateGateOutcome, DEFAULT_MAX_FLAKY_RETRIES,
    DEFAULT_OPTIMISTIC_BATCH_SIZE, OptimisticLandPipeline, OptimisticQueueConfig,
    OptimisticQueueState, QueueError,
};
pub use sandbox::{
    CancelController, CancelToken, SandboxCommandSpec, SandboxConfig, SandboxIsolation,
    SandboxOutput, SandboxRunner, WorkerError,
};
pub use worker::{
    BatchHandle, WarmWorkerPool, WorkerEvent, WorkerJob, WorkerJobResult, WorkerOutputCapture,
    WorkerPoolConfig,
};
