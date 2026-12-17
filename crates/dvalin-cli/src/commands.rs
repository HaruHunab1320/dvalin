//! `clap` command definitions, `CliApp` execution engine, and local-to-remote workflows.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, CanonicalPath, CapabilityScope, CasStore, Changeset, ChangesetId, DeltaKind,
    DirtyEntry, DirtyEntryKind, DvalinError, EntryKind, FileMode, LeafEntry, LeafKind,
    MAX_MERKLE_WALK_DEPTH, MaterializeRequest, ObjectId, PathDelta, Permission, RefName, RepoId,
    StoredChangeset, Tree, TreeId, WalSeq, WorkspaceBackendKind, WorkspaceHandle, WorkspaceId,
    WorkspaceProvider, WorkspaceStatus, build_merkle_tree, validate_symlink_target,
};
use dvalin_proto::v1::{
    AffectedPathsRequest, AffectedPathsResponse, ApiError, BlamePathRequest, BlamePathResponse,
    CapabilityTokenPayload, CliExitCode, CommitRequest, DiffChangesetsRequest,
    DiffChangesetsResponse, Ed25519PublicKey, GetBatchRequest, HasManyRequest, LandRequest,
    LandResponse, ListTreeRequest, ListTreeResponse, LogHistoryRequest, LogHistoryResponse,
    NdjsonEvent, ObjectEncoding, PathConflict, ReadFileRequest, ReadFileResponse,
    SignedCapabilityToken,
};
use dvalin_workspace::{FileDiffEntry, LocalWorkspaceConfig, LocalWorkspaceProvider};
use serde::{Deserialize, Serialize};

use crate::client::{
    DvalinClient, DvalinClientConfig, MAX_PUT_BATCH_BYTES, decode_frames_into_cas,
    encode_objects_as_frames,
};
use crate::error::{CliError, Result};
use crate::keys::{
    WorkspaceConfig, config_file_path, dvalin_dir, encode_bearer_token, find_workspace_root,
    generate_keypair_file, load_public_key_hex, load_signing_key, public_key_from_signing_key,
    random_token_id, sign_capability_token, workspaces_dir,
};
use crate::output::{
    OutputMode, dirty_kind_code, format_error_output, format_human_affected, format_human_blame,
    format_human_commit, format_human_history, format_human_list_tree, format_human_read_file,
    format_human_remote_diff, format_json_ok, format_ndjson_events,
};

const CAS_SYNC_BATCH_SIZE: usize = 128;
static REFRESH_STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Top-level `dvalin` CLI argument parser.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "dvalin",
    version,
    about = "Dvalin distributed CoW VCS and Forge client"
)]
pub struct Cli {
    /// Emit a single deterministic `CliJsonEnvelope` `JSON` line to stdout.
    #[arg(long, global = true, conflicts_with = "ndjson")]
    pub json: bool,

    /// Emit newline-delimited `NdjsonEvent` streaming `JSON` lines to stdout.
    #[arg(long, global = true, conflicts_with = "json")]
    pub ndjson: bool,

    /// Override the remote `dvalind` server URL (falls back to `DVALIN_SERVER` and config).
    #[arg(long, global = true, value_name = "URL")]
    pub server: Option<String>,

    /// Override the bearer capability token (falls back to `DVALIN_TOKEN` and config).
    #[arg(long, global = true, value_name = "TOKEN")]
    pub token: Option<String>,

    /// Path to a custom TLS CA `PEM` certificate (falls back to `DVALIN_CA_CERT` and config).
    #[arg(long = "ca-cert", global = true, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Working directory override (defaults to current working directory).
    #[arg(long, global = true, value_name = "DIR")]
    pub cwd: Option<PathBuf>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Primary `dvalin` CLI subcommands.
#[derive(Clone, Debug, Subcommand)]
pub enum Command {
    /// Initialize `.dvalin` metadata, local `NVMe` CAS, and workspace state directories.
    Init(InitArgs),
    /// Download a changeset's missing CAS objects and materialize a `CoW` workspace.
    Checkout(CheckoutArgs),
    /// Run `O(edited)` local dirty detection via `LocalWorkspaceProvider`.
    Status(StatusArgs),
    /// Inspect local dirty file diffs or diff two remote changesets.
    Diff(DiffArgs),
    /// Upload modified blobs and canonical `Tree` objects and record a server commit.
    Commit(CommitArgs),
    /// Optimistically land a changeset onto a target reference.
    Land(LandArgs),
    /// Fetch the target reference head and update the local workspace.
    Sync(SyncArgs),
    /// Manage local `CoW` workspaces (`list`, `create`, `prune`).
    Workspace {
        /// Workspace management operation.
        #[command(subcommand)]
        command: WorkspaceCommand,
    },
    /// Execute strictly checkout-free API queries against `dvalind`.
    Query {
        /// Query operation.
        #[command(subcommand)]
        command: QueryCommand,
    },
    /// Manage local `Ed25519` keys and self-signed development capability tokens.
    Auth {
        /// Authentication / key management operation.
        #[command(subcommand)]
        command: AuthCommand,
    },
}

/// Arguments for `dvalin init`.
#[derive(Clone, Debug, Default, Args)]
pub struct InitArgs {
    /// Default repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Default authoring actor identifier.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
    /// Default branch or reference name (e.g., `refs/heads/main`).
    #[arg(long, value_name = "REF")]
    pub branch: Option<String>,
    /// Default local workspace identifier.
    #[arg(long = "workspace-id", value_name = "ID")]
    pub workspace_id: Option<String>,
    /// Reinitialize `.dvalin/config.json` even if already present.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `dvalin checkout`.
#[derive(Clone, Debug, Default, Args)]
pub struct CheckoutArgs {
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Reference name to resolve and check out.
    #[arg(long = "ref", value_name = "REF", conflicts_with = "changeset")]
    pub ref_name: Option<String>,
    /// Explicit changeset digest to check out.
    #[arg(long, value_name = "CHANGESET_ID", conflicts_with = "ref_name")]
    pub changeset: Option<String>,
    /// Sparse repository-relative path prefixes to materialize.
    #[arg(long = "sparse", value_name = "PREFIX", num_args = 1..)]
    pub sparse: Vec<String>,
    /// Local workspace identifier (defaults to configured workspace or `default`).
    #[arg(long = "workspace-id", value_name = "ID")]
    pub workspace_id: Option<String>,
    /// Authoring actor identifier recorded on workspace metadata.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
    /// Optional explicit workspace destination path.
    #[arg(long, value_name = "PATH")]
    pub dest: Option<PathBuf>,
    /// Replace an existing local workspace with the same identifier.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `dvalin status`.
#[derive(Clone, Debug, Default, Args)]
pub struct StatusArgs {
    /// Workspace identifier (defaults to active workspace in `.dvalin/config.json`).
    #[arg(long = "workspace-id", value_name = "ID")]
    pub workspace_id: Option<String>,
}

/// Arguments for `dvalin diff`.
#[derive(Clone, Debug, Default, Args)]
pub struct DiffArgs {
    /// Local workspace identifier (defaults to active workspace).
    #[arg(long = "workspace-id", value_name = "ID")]
    pub workspace_id: Option<String>,
    /// Base changeset digest for server-side diffing.
    #[arg(long, value_name = "CHANGESET_ID")]
    pub base: Option<String>,
    /// Target changeset digest for server-side diffing.
    #[arg(long, value_name = "CHANGESET_ID")]
    pub target: Option<String>,
    /// Optional canonical path prefix filter.
    #[arg(long, value_name = "PREFIX")]
    pub prefix: Option<String>,
    /// Target repository for server-side diffing.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
}

/// Arguments for `dvalin commit`.
#[derive(Clone, Debug, Args)]
pub struct CommitArgs {
    /// Commit message describing the changeset.
    #[arg(short = 'm', long, value_name = "MESSAGE")]
    pub message: String,
    /// Workspace identifier (defaults to active workspace).
    #[arg(long = "workspace-id", value_name = "ID")]
    pub workspace_id: Option<String>,
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Authoring actor identifier.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
    /// Reference name to advance atomically with this commit.
    #[arg(long = "ref", value_name = "REF")]
    pub ref_name: Option<String>,
    /// Commit without advancing any remote reference.
    #[arg(long = "no-update-ref")]
    pub no_update_ref: bool,
    /// Allow creating a commit even when no local files changed.
    #[arg(long = "allow-empty")]
    pub allow_empty: bool,
}

/// Arguments for `dvalin land`.
#[derive(Clone, Debug, Default, Args)]
pub struct LandArgs {
    /// Candidate changeset digest to land (defaults to workspace `base_changeset`).
    #[arg(long, value_name = "CHANGESET_ID")]
    pub changeset: Option<String>,
    /// Target reference name (defaults to configured branch or `refs/heads/main`).
    #[arg(long = "target-ref", value_name = "REF")]
    pub target_ref: Option<String>,
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Authorizing actor identifier.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
    /// Optional expected head changeset for strict CAS landing.
    #[arg(long = "expected-head", value_name = "CHANGESET_ID")]
    pub expected_head: Option<String>,
}

/// Arguments for `dvalin sync`.
#[derive(Clone, Debug, Default, Args)]
pub struct SyncArgs {
    /// Target reference name to sync to (defaults to configured branch or `refs/heads/main`).
    #[arg(long = "ref", value_name = "REF")]
    pub ref_name: Option<String>,
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Local workspace identifier to update.
    #[arg(long = "workspace-id", value_name = "ID")]
    pub workspace_id: Option<String>,
    /// Actor identity recorded on updated workspace metadata.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
    /// Optional sparse prefix override.
    #[arg(long = "sparse", value_name = "PREFIX", num_args = 1..)]
    pub sparse: Vec<String>,
    /// Discard uncommitted local modifications when updating the workspace.
    #[arg(long)]
    pub force: bool,
}

/// Subcommands under `dvalin workspace`.
#[derive(Clone, Debug, Subcommand)]
pub enum WorkspaceCommand {
    /// List locally materialized workspaces.
    List,
    /// Materialize a new local `CoW` workspace.
    Create(WorkspaceCreateArgs),
    /// Destroy inactive or specified local workspaces.
    Prune(WorkspacePruneArgs),
}

/// Arguments for `dvalin workspace create`.
#[derive(Clone, Debug, Default, Args)]
pub struct WorkspaceCreateArgs {
    /// Workspace identifier (positional).
    #[arg(
        value_name = "WORKSPACE_ID",
        required_unless_present = "workspace_id_flag"
    )]
    pub workspace_id: Option<String>,
    /// Workspace identifier (flag form).
    #[arg(
        long = "workspace-id",
        value_name = "WORKSPACE_ID",
        conflicts_with = "workspace_id"
    )]
    pub workspace_id_flag: Option<String>,
    /// Reference name to resolve remotely when checking out a fresh ref.
    #[arg(long = "ref", value_name = "REF", conflicts_with = "changeset")]
    pub ref_name: Option<String>,
    /// Explicit changeset digest to materialize.
    #[arg(long, value_name = "CHANGESET_ID", conflicts_with = "ref_name")]
    pub changeset: Option<String>,
    /// Sparse repository-relative path prefixes.
    #[arg(long = "sparse", value_name = "PREFIX", num_args = 1..)]
    pub sparse: Vec<String>,
    /// Optional destination path override.
    #[arg(long, value_name = "PATH")]
    pub dest: Option<PathBuf>,
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Actor identity owning the workspace.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
    /// Set the newly created workspace as the active workspace in `.dvalin/config.json`.
    #[arg(long)]
    pub activate: bool,
}

/// Arguments for `dvalin workspace prune`.
#[derive(Clone, Debug, Default, Args)]
pub struct WorkspacePruneArgs {
    /// Specific workspace identifier(s) to prune (positional).
    #[arg(value_name = "WORKSPACE_ID")]
    pub workspace_ids: Vec<String>,
    /// Specific workspace identifier(s) to prune (flag form).
    #[arg(long = "workspace-id", value_name = "WORKSPACE_ID")]
    pub workspace_id_flags: Vec<String>,
    /// Prune all local workspaces including the currently active workspace.
    #[arg(long)]
    pub all: bool,
}

/// Subcommands under `dvalin query` (strictly checkout-free).
#[derive(Clone, Debug, Subcommand)]
pub enum QueryCommand {
    /// Read file contents at a specific changeset without a checkout.
    Read(QueryReadArgs),
    /// List directory entries at a changeset without a checkout.
    Tree(QueryTreeArgs),
    /// Diff two changesets server-side without a checkout.
    Diff(QueryDiffArgs),
    /// Walk changeset history starting from a head changeset.
    History(QueryHistoryArgs),
    /// Query path-level attribution without walking full working trees.
    Blame(QueryBlameArgs),
    /// Query affected paths and directory Merkle hashes between two changesets.
    Affected(QueryAffectedArgs),
}

/// Arguments for `dvalin query read`.
#[derive(Clone, Debug, Default, Args)]
pub struct QueryReadArgs {
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Changeset digest to read from.
    #[arg(long, value_name = "CHANGESET_ID", conflicts_with = "ref_name")]
    pub changeset: Option<String>,
    /// Optional reference name resolved to a changeset via `GET /v1/refs/{repo}`.
    #[arg(long = "ref", value_name = "REF", conflicts_with = "changeset")]
    pub ref_name: Option<String>,
    /// Repository-relative canonical file path (flag form).
    #[arg(long, value_name = "PATH", required_unless_present = "path_pos")]
    pub path: Option<String>,
    /// Repository-relative canonical file path (positional form).
    #[arg(value_name = "PATH", conflicts_with = "path")]
    pub path_pos: Option<String>,
    /// Optional byte offset for partial reads.
    #[arg(long, value_name = "BYTES")]
    pub offset: Option<u64>,
    /// Optional maximum byte count to return.
    #[arg(long = "limit-bytes", value_name = "BYTES")]
    pub limit_bytes: Option<u64>,
}

/// Arguments for `dvalin query tree`.
#[derive(Clone, Debug, Default, Args)]
pub struct QueryTreeArgs {
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Changeset digest to inspect.
    #[arg(long, value_name = "CHANGESET_ID", conflicts_with = "ref_name")]
    pub changeset: Option<String>,
    /// Optional reference name resolved via `GET /v1/refs/{repo}`.
    #[arg(long = "ref", value_name = "REF", conflicts_with = "changeset")]
    pub ref_name: Option<String>,
    /// Optional subdirectory path (`None` lists root).
    #[arg(long, value_name = "DIR")]
    pub dir: Option<String>,
    /// Recurse into subdirectories.
    #[arg(long)]
    pub recursive: bool,
}

/// Arguments for `dvalin query diff`.
#[derive(Clone, Debug, Args)]
pub struct QueryDiffArgs {
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Base changeset digest.
    #[arg(long, value_name = "CHANGESET_ID")]
    pub base: String,
    /// Target changeset digest.
    #[arg(long, value_name = "CHANGESET_ID")]
    pub target: String,
    /// Optional path prefix filter.
    #[arg(long, value_name = "PREFIX")]
    pub prefix: Option<String>,
}

/// Arguments for `dvalin query history`.
#[derive(Clone, Debug, Default, Args)]
pub struct QueryHistoryArgs {
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Starting changeset head digest.
    #[arg(long, value_name = "CHANGESET_ID", conflicts_with = "ref_name")]
    pub head: Option<String>,
    /// Optional reference name resolved via `GET /v1/refs/{repo}`.
    #[arg(long = "ref", value_name = "REF", conflicts_with = "head")]
    pub ref_name: Option<String>,
    /// Maximum number of changesets to return.
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
}

/// Arguments for `dvalin query blame`.
#[derive(Clone, Debug, Default, Args)]
pub struct QueryBlameArgs {
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Starting changeset head digest.
    #[arg(long, value_name = "CHANGESET_ID", conflicts_with = "ref_name")]
    pub head: Option<String>,
    /// Optional reference name resolved via `GET /v1/refs/{repo}`.
    #[arg(long = "ref", value_name = "REF", conflicts_with = "head")]
    pub ref_name: Option<String>,
    /// Target canonical file path (flag form).
    #[arg(long, value_name = "PATH", required_unless_present = "path_pos")]
    pub path: Option<String>,
    /// Target canonical file path (positional form).
    #[arg(value_name = "PATH", conflicts_with = "path")]
    pub path_pos: Option<String>,
    /// Maximum number of blame entries to return.
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
}

/// Arguments for `dvalin query affected`.
#[derive(Clone, Debug, Args)]
pub struct QueryAffectedArgs {
    /// Target repository identifier.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Base changeset digest (`None` compares against empty tree).
    #[arg(long, value_name = "CHANGESET_ID")]
    pub base: Option<String>,
    /// Candidate changeset digest.
    #[arg(long, value_name = "CHANGESET_ID")]
    pub candidate: String,
}

/// Subcommands under `dvalin auth`.
#[derive(Clone, Debug, Subcommand)]
pub enum AuthCommand {
    /// Generate a new `Ed25519` keypair file.
    Keygen(AuthKeygenArgs),
    /// Print the 64-character lowercase hex public key for a signing key file.
    Pubkey(AuthPubkeyArgs),
    /// Mint and sign a self-signed development `SignedCapabilityToken`.
    #[command(name = "token-sign")]
    TokenSign(AuthTokenSignArgs),
}

/// Arguments for `dvalin auth keygen`.
#[derive(Clone, Debug, Default, Args)]
pub struct AuthKeygenArgs {
    /// Destination keypair file path (defaults to `.dvalin/id_ed25519.json` under `--cwd`).
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Overwrite an existing non-empty key file.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `dvalin auth pubkey`.
#[derive(Clone, Debug, Default, Args)]
pub struct AuthPubkeyArgs {
    /// Signing key file path (flag form).
    #[arg(long, value_name = "PATH", required_unless_present = "key_pos")]
    pub key: Option<PathBuf>,
    /// Signing key file path (positional form).
    #[arg(value_name = "PATH", conflicts_with = "key")]
    pub key_pos: Option<PathBuf>,
}

/// Arguments for `dvalin auth token-sign`.
#[derive(Clone, Debug, Args)]
pub struct AuthTokenSignArgs {
    /// Path to issuer `Ed25519` signing key file.
    #[arg(long, value_name = "PATH")]
    pub key: PathBuf,
    /// Target repository scope.
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// Subject actor identity (defaults to configured actor or `agent:local`).
    #[arg(long, value_name = "ACTOR")]
    pub subject: Option<String>,
    /// Issuer actor identity (defaults to `subject`).
    #[arg(long, value_name = "ACTOR")]
    pub issuer: Option<String>,
    /// Subject `Ed25519` public key hex (defaults to public key of `--key`).
    #[arg(long = "subject-pubkey", value_name = "HEX")]
    pub subject_pubkey: Option<String>,
    /// Explicit token ID (defaults to a random `tok_...` identifier).
    #[arg(long = "token-id", value_name = "ID")]
    pub token_id: Option<String>,
    /// Optional scoped path prefixes (`empty` grants access across the entire repository).
    #[arg(long = "prefix", value_name = "PREFIX")]
    pub prefixes: Vec<String>,
    /// Permissions (`read`, `write`, `land`, `worker`, `admin`; defaults to `read,write`).
    #[arg(long = "permission", value_name = "PERM")]
    pub permissions: Vec<String>,
    /// Token lifetime in seconds from now.
    #[arg(long = "ttl-secs", default_value_t = 3600)]
    pub ttl_secs: u64,
    /// Persist the signed bearer token into `.dvalin/config.json` if initialized.
    #[arg(long)]
    pub save: bool,
}

/// Structured output returned by `dvalin init`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitOutput {
    /// Project root directory containing `.dvalin/`.
    pub root_dir: PathBuf,
    /// Path to `.dvalin/config.json`.
    pub config_path: PathBuf,
    /// Local CAS directory.
    pub cas_dir: PathBuf,
    /// Local projection cache directory.
    pub cache_dir: PathBuf,
    /// Local workspaces root directory.
    pub workspaces_dir: PathBuf,
    /// Whether a bearer capability token was persisted into `.dvalin/config.json`.
    #[serde(default)]
    pub token_configured: bool,
    /// Saved workspace configuration with raw bearer token redacted.
    pub config: WorkspaceConfig,
}

/// Structured output returned by `dvalin checkout` and `dvalin workspace create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutOutput {
    /// Checked-out repository.
    pub repo: RepoId,
    /// Materialized workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Checked-out base changeset digest.
    pub base_changeset: ChangesetId,
    /// Root tree digest materialized into the workspace.
    pub root_tree: TreeId,
    /// Host filesystem path of the writable workspace directory.
    pub root_path: String,
    /// Copy-on-Write backend used to materialize the workspace.
    pub backend: WorkspaceBackendKind,
    /// Active sparse prefixes (`empty` indicates full checkout).
    pub sparse_prefixes: Vec<CanonicalPath>,
    /// Number of CAS objects downloaded from the server during this command.
    pub downloaded_objects: usize,
    /// Elapsed wall-clock milliseconds.
    pub elapsed_ms: u64,
}

/// Structured local workspace diff output returned by `dvalin diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDiffOutput {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Base changeset checked out in the workspace.
    pub base_changeset: ChangesetId,
    /// Edited file diff entries.
    pub entries: Vec<FileDiffEntry>,
}

/// Unified diff output returned by `dvalin diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiffOutput {
    /// Local edited-file diff computed via `LocalWorkspaceProvider`.
    Local(LocalDiffOutput),
    /// Server-side diff between two changesets.
    Remote(DiffChangesetsResponse),
}

/// Structured output returned by `dvalin commit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOutput {
    /// Committed immutable changeset.
    pub changeset: Changeset,
    /// Server WAL sequence number assigned to the commit.
    pub seq: WalSeq,
    /// Updated reference optimistic version, if `update_ref` was supplied.
    pub ref_version: Option<u64>,
    /// Number of CAS objects uploaded to the server during commit.
    pub uploaded_objects: usize,
}

/// Structured output returned by `dvalin land` on clean landing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandOutput {
    /// Target reference that was updated.
    pub target_ref: RefName,
    /// Resulting head changeset digest on `target_ref`.
    pub head: ChangesetId,
    /// New optimistic reference version.
    pub ref_version: u64,
    /// WAL sequence number of the landed changeset.
    pub seq: WalSeq,
}

/// Structured output returned by `dvalin sync`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOutput {
    /// Synchronized repository.
    pub repo: RepoId,
    /// Target reference tracked by this sync.
    pub target_ref: RefName,
    /// Workspace identifier updated.
    pub workspace_id: WorkspaceId,
    /// Previous base changeset before sync, if any.
    pub previous_changeset: Option<ChangesetId>,
    /// New head changeset after sync.
    pub head_changeset: ChangesetId,
    /// New root tree digest after sync.
    pub root_tree: TreeId,
    /// Host path of the materialized workspace.
    pub root_path: String,
    /// True when the workspace changed to a new changeset or projection.
    pub updated: bool,
    /// Number of CAS objects downloaded during sync.
    pub downloaded_objects: usize,
}

/// Summary of one locally materialized workspace returned by `dvalin workspace list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSummary {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Base changeset digest.
    pub base_changeset: ChangesetId,
    /// Root tree digest.
    pub root_tree: TreeId,
    /// Copy-on-Write backend.
    pub backend: WorkspaceBackendKind,
    /// Writable workspace directory path.
    pub root_path: PathBuf,
    /// True if this workspace is the active workspace in `.dvalin/config.json`.
    pub active: bool,
}

/// Output returned by `dvalin workspace list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceListOutput {
    /// Discovered local workspaces sorted by `workspace_id`.
    pub workspaces: Vec<WorkspaceSummary>,
}

/// Output returned by `dvalin workspace prune`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePruneOutput {
    /// Workspaces destroyed during pruning.
    pub pruned: Vec<WorkspaceId>,
    /// Workspaces kept locally.
    pub kept: Vec<WorkspaceId>,
}

/// Output returned by `dvalin auth keygen`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthKeygenOutput {
    /// Filesystem path where the keypair file was stored.
    pub key_path: PathBuf,
    /// Corresponding `Ed25519` public key.
    pub public_key: Ed25519PublicKey,
}

/// Output returned by `dvalin auth pubkey`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPubkeyOutput {
    /// Extracted `Ed25519` public key.
    pub public_key: Ed25519PublicKey,
}

/// Output returned by `dvalin auth token-sign`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthTokenSignOutput {
    /// Hex-encoded `SignedCapabilityToken` `JSON` ready for `Authorization: Bearer <token>`.
    pub token: String,
    /// Structured signed capability token.
    pub signed_token: SignedCapabilityToken,
}

/// Typed payload produced by executing a CLI command via [`CliApp`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CommandPayload {
    /// Output from `init`.
    Init(InitOutput),
    /// Output from `checkout` or `workspace create`.
    Checkout(CheckoutOutput),
    /// Output from `status`.
    Status(WorkspaceStatus),
    /// Output from `diff`.
    Diff(DiffOutput),
    /// Output from `commit`.
    Commit(CommitOutput),
    /// Output from `land`.
    Land(LandOutput),
    /// Output from `sync`.
    Sync(SyncOutput),
    /// Output from `workspace list`.
    WorkspaceList(WorkspaceListOutput),
    /// Output from `workspace prune`.
    WorkspacePrune(WorkspacePruneOutput),
    /// Output from `query read`.
    QueryRead(ReadFileResponse),
    /// Output from `query tree`.
    QueryTree(ListTreeResponse),
    /// Output from `query diff`.
    QueryDiff(DiffChangesetsResponse),
    /// Output from `query history`.
    QueryHistory(LogHistoryResponse),
    /// Output from `query blame`.
    QueryBlame(BlamePathResponse),
    /// Output from `query affected`.
    QueryAffected(AffectedPathsResponse),
    /// Output from `auth keygen`.
    AuthKeygen(AuthKeygenOutput),
    /// Output from `auth pubkey`.
    AuthPubkey(AuthPubkeyOutput),
    /// Output from `auth token-sign`.
    AuthTokenSign(AuthTokenSignOutput),
}

/// Complete result of executing one CLI command, including exit code, rendered output, and
/// structured payload or error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandExecution {
    /// Canonical subcommand name (e.g., `status`, `land`, `query.read`).
    pub command: String,
    /// Output formatting mode selected by caller flags.
    pub mode: OutputMode,
    /// Deterministic exit code matching `dvalin_proto::v1::CliExitCode`.
    pub exit_code: CliExitCode,
    /// Rendered stdout text (`Human`, `--json` envelope, or `--ndjson` lines).
    pub stdout: String,
    /// Rendered stderr text (`Human` error text, empty in `--json`/`--ndjson`).
    pub stderr: String,
    /// Typed success payload when `exit_code == CliExitCode::Success`.
    pub payload: Option<CommandPayload>,
    /// Structured error payload when `exit_code != CliExitCode::Success`.
    pub error: Option<ApiError>,
}

/// Reusable library entrypoint for executing `dvalin` commands in-process (`main.rs` and
/// `dvalin-sim`).
#[derive(Clone, Debug, Default)]
pub struct CliApp {
    default_cwd: Option<PathBuf>,
}

impl CliApp {
    /// Creates a new [`CliApp`] with an optional default working directory.
    #[must_use]
    pub const fn new(default_cwd: Option<PathBuf>) -> Self {
        Self { default_cwd }
    }

    /// Parses CLI arguments using `clap` and executes the resulting command.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::InvalidInput`] if argument parsing fails (note `--help` and `--version`
    /// print via `clap` or should be handled by `main.rs` directly via `Cli::try_parse`).
    pub async fn run_args<I, T>(&self, args: I) -> Result<CommandExecution>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let cli = Cli::try_parse_from(args)
            .map_err(|err| CliError::InvalidInput(err.to_string().trim().to_owned()))?;
        Ok(self.run(cli).await)
    }

    /// Executes a parsed [`Cli`] command, never panicking and always producing a deterministic
    /// [`CommandExecution`] with [`CliExitCode`], formatted output, and typed payload/error.
    pub async fn run(&self, cli: Cli) -> CommandExecution {
        let command_name = command_label(&cli.command).to_owned();
        let mode = match OutputMode::from_flags(cli.json, cli.ndjson) {
            Ok(mode) => mode,
            Err(err) => return execution_from_error(&command_name, OutputMode::Human, &err),
        };

        let mut events = Vec::new();
        match self.execute_inner(&cli, &mut events).await {
            Ok(outcome) => render_success(&command_name, mode, outcome, &events),
            Err(err) => render_error(&command_name, mode, &err, &events),
        }
    }

    async fn execute_inner(
        &self,
        cli: &Cli,
        events: &mut Vec<NdjsonEvent>,
    ) -> Result<SuccessOutcome> {
        let cwd = self.resolve_cwd(cli.cwd.as_deref())?;
        match &cli.command {
            Command::Init(args) => cmd_init(&cwd, cli, args),
            Command::Checkout(args) => cmd_checkout(&cwd, cli, args, events).await,
            Command::Status(args) => cmd_status(&cwd, args).await,
            Command::Diff(args) => cmd_diff(&cwd, cli, args).await,
            Command::Commit(args) => cmd_commit(&cwd, cli, args, events).await,
            Command::Land(args) => cmd_land(&cwd, cli, args, events).await,
            Command::Sync(args) => cmd_sync(&cwd, cli, args, events).await,
            Command::Workspace { command } => cmd_workspace(&cwd, cli, command, events).await,
            Command::Query { command } => cmd_query(&cwd, cli, command).await,
            Command::Auth { command } => cmd_auth(&cwd, command),
        }
    }

    fn resolve_cwd(&self, override_dir: Option<&Path>) -> Result<PathBuf> {
        match override_dir.or(self.default_cwd.as_deref()) {
            Some(path) => Ok(path.to_path_buf()),
            None => Ok(std::env::current_dir()?),
        }
    }
}

/// Convenience function executing a parsed [`Cli`] via [`CliApp`].
pub async fn run_command(cli: Cli) -> CommandExecution {
    CliApp::default().run(cli).await
}

struct SuccessOutcome {
    payload: CommandPayload,
    human: String,
    ndjson_extra: Vec<NdjsonEvent>,
}

fn render_success(
    command: &str,
    mode: OutputMode,
    outcome: SuccessOutcome,
    stream_events: &[NdjsonEvent],
) -> CommandExecution {
    let stdout = match mode {
        OutputMode::Human => outcome.human,
        OutputMode::Json => match format_json_ok(command, &outcome.payload) {
            Ok(mut line) => {
                line.push('\n');
                line
            }
            Err(err) => return execution_from_error(command, mode, &err),
        },
        OutputMode::Ndjson => {
            let mut all_events = stream_events.to_vec();
            all_events.extend(outcome.ndjson_extra);
            if all_events.is_empty()
                || !all_events
                    .iter()
                    .any(|ev| !matches!(ev, NdjsonEvent::Progress { .. }))
            {
                let summary = serde_json::to_string(&outcome.payload)
                    .unwrap_or_else(|_| outcome.human.trim().to_owned());
                all_events.push(NdjsonEvent::Diagnostic {
                    level: "info".to_owned(),
                    message: summary,
                });
            }
            all_events.push(NdjsonEvent::Finished {
                exit_code: CliExitCode::Success,
                error: None,
            });
            match format_ndjson_events(&all_events) {
                Ok(text) => text,
                Err(err) => return execution_from_error(command, mode, &err),
            }
        }
    };

    CommandExecution {
        command: command.to_owned(),
        mode,
        exit_code: CliExitCode::Success,
        stdout,
        stderr: String::new(),
        payload: Some(outcome.payload),
        error: None,
    }
}

fn render_error(
    command: &str,
    mode: OutputMode,
    err: &CliError,
    stream_events: &[NdjsonEvent],
) -> CommandExecution {
    if mode == OutputMode::Ndjson && !stream_events.is_empty() {
        let mut all = stream_events.to_vec();
        if let CliError::LandConflict {
            target_ref,
            current_head,
            conflicts,
        } = err
        {
            all.push(NdjsonEvent::Diagnostic {
                level: "warn".to_owned(),
                message: format!(
                    "land onto `{target_ref}` conflicted at head {current_head} ({} path(s))",
                    conflicts.len()
                ),
            });
        }
        let api_err = err.to_api_error();
        all.push(NdjsonEvent::Finished {
            exit_code: err.exit_code(),
            error: Some(api_err.clone()),
        });
        if let Ok(stdout) = format_ndjson_events(&all) {
            return CommandExecution {
                command: command.to_owned(),
                mode,
                exit_code: err.exit_code(),
                stdout,
                stderr: String::new(),
                payload: None,
                error: Some(api_err),
            };
        }
    }
    execution_from_error(command, mode, err)
}

fn execution_from_error(command: &str, mode: OutputMode, err: &CliError) -> CommandExecution {
    let api_err = err.to_api_error();
    let (stdout, stderr) = format_error_output(mode, command, err)
        .unwrap_or_else(|_| (String::new(), format!("error: {err}\n")));
    CommandExecution {
        command: command.to_owned(),
        mode,
        exit_code: err.exit_code(),
        stdout,
        stderr,
        payload: None,
        error: Some(api_err),
    }
}

#[must_use]
const fn command_label(cmd: &Command) -> &'static str {
    match cmd {
        Command::Init(_) => "init",
        Command::Checkout(_) => "checkout",
        Command::Status(_) => "status",
        Command::Diff(_) => "diff",
        Command::Commit(_) => "commit",
        Command::Land(_) => "land",
        Command::Sync(_) => "sync",
        Command::Workspace { command } => match command {
            WorkspaceCommand::List => "workspace.list",
            WorkspaceCommand::Create(_) => "workspace.create",
            WorkspaceCommand::Prune(_) => "workspace.prune",
        },
        Command::Query { command } => match command {
            QueryCommand::Read(_) => "query.read",
            QueryCommand::Tree(_) => "query.tree",
            QueryCommand::Diff(_) => "query.diff",
            QueryCommand::History(_) => "query.history",
            QueryCommand::Blame(_) => "query.blame",
            QueryCommand::Affected(_) => "query.affected",
        },
        Command::Auth { command } => match command {
            AuthCommand::Keygen(_) => "auth.keygen",
            AuthCommand::Pubkey(_) => "auth.pubkey",
            AuthCommand::TokenSign(_) => "auth.token-sign",
        },
    }
}

fn cmd_init(cwd: &Path, cli: &Cli, args: &InitArgs) -> Result<SuccessOutcome> {
    let cfg_path = config_file_path(cwd);
    if cfg_path.exists() && !args.force {
        return Err(CliError::Conflict(format!(
            "dvalin workspace already initialized at `{}` (pass `--force` to reinitialize)",
            dvalin_dir(cwd).display()
        )));
    }

    let cas_dir = dvalin_dir(cwd).join("cas");
    let cache_dir = dvalin_dir(cwd).join("cache");
    let ws_dir = workspaces_dir(cwd);
    fs::create_dir_all(&ws_dir).map_err(|err| CliError::io_path(&ws_dir, err))?;
    let _cas = LocalNvmeCas::new(LocalCasConfig::new(&cas_dir))?;

    let mut config = WorkspaceConfig::new(cas_dir.clone(), cache_dir.clone());
    config.server_url.clone_from(&cli.server);
    config.token.clone_from(&cli.token);
    config.ca_cert_path.clone_from(&cli.ca_cert);

    if let Some(repo) = &args.repo {
        config.repo = Some(RepoId::parse(repo)?);
    }
    if let Some(actor) = &args.actor {
        config.actor = Some(ActorId::parse(actor)?);
    }
    if let Some(branch) = &args.branch {
        config.branch = Some(RefName::parse(branch)?);
    }
    if let Some(ws_id) = &args.workspace_id {
        config.workspace_id = Some(WorkspaceId::parse(ws_id)?);
    }

    config.save(&cfg_path)?;

    let token_configured = config
        .token
        .as_deref()
        .is_some_and(|raw| !raw.trim().is_empty());
    let mut redacted_config = config;
    redacted_config.token = token_configured.then(|| "[REDACTED]".to_owned());

    let out = InitOutput {
        root_dir: cwd.to_path_buf(),
        config_path: cfg_path,
        cas_dir,
        cache_dir,
        workspaces_dir: ws_dir,
        token_configured,
        config: redacted_config,
    };
    let token_label = if token_configured {
        "[REDACTED]"
    } else {
        "none"
    };
    let human = format!(
        "initialized dvalin metadata in `{}` (token: {token_label})\n",
        dvalin_dir(cwd).display()
    );
    Ok(SuccessOutcome {
        payload: CommandPayload::Init(out),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_checkout(
    cwd: &Path,
    cli: &Cli,
    args: &CheckoutArgs,
    events: &mut Vec<NdjsonEvent>,
) -> Result<SuccessOutcome> {
    let ctx = WorkspaceContext::load(cwd)?;
    let repo = resolve_repo(args.repo.as_deref(), &ctx.config)?;
    let actor = resolve_actor(args.actor.as_deref(), &ctx.config)?;
    let workspace_id = resolve_workspace_id(
        args.workspace_id.as_deref(),
        cwd,
        &ctx.root_dir,
        ctx.config.workspace_id.as_ref(),
    )?;
    let sparse_prefixes = parse_canonical_paths(&args.sparse)?;
    let client = build_client(cli, Some(&ctx.config))?;

    let (resolved_branch, changeset_id) = resolve_checkout_target(
        &client,
        &repo,
        args.ref_name.as_deref(),
        args.changeset.as_deref(),
        ctx.config.branch.as_ref(),
    )
    .await?;

    let stored = client.get_changeset(&repo, &changeset_id).await?;
    let root_tree = stored.changeset.tree;

    let cas = ctx.open_cas()?;
    let mut downloaded_objects =
        sync_tree_from_server(&client, &cas, &repo, root_tree, &sparse_prefixes, events).await?;
    let provider = ctx.open_workspace_provider();

    let existing_meta = if args.force && ctx.workspace_exists(&workspace_id) {
        Some(ctx.load_workspace_meta(&workspace_id)?)
    } else {
        None
    };

    let dest_hint = args
        .dest
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    let (handle, elapsed_ms) = materialize_or_refresh_with_sparse_compat(
        SparseMaterializeContext {
            ctx: &ctx,
            provider: &provider,
            cas: &cas,
            client: Some(&client),
            repo: &repo,
            actor: &actor,
            workspace_id: &workspace_id,
            existing_meta: existing_meta.as_ref(),
            changeset: changeset_id,
            root_tree,
            sparse_prefixes: &sparse_prefixes,
            destination_hint: dest_hint,
        },
        events,
        &mut downloaded_objects,
    )
    .await?;

    let mut updated_cfg = ctx.config.clone();
    updated_cfg.repo = Some(repo.clone());
    updated_cfg.actor = Some(actor);
    if let Some(branch) = resolved_branch {
        updated_cfg.branch = Some(branch);
    }
    updated_cfg.workspace_id = Some(workspace_id.clone());
    updated_cfg.base_changeset = Some(changeset_id);
    updated_cfg.root_tree = Some(root_tree);
    updated_cfg.sparse_prefixes.clone_from(&sparse_prefixes);
    updated_cfg.save(&ctx.config_path)?;

    let out = CheckoutOutput {
        repo,
        workspace_id: workspace_id.clone(),
        base_changeset: changeset_id,
        root_tree,
        root_path: handle.root_path.clone(),
        backend: handle.backend,
        sparse_prefixes,
        downloaded_objects,
        elapsed_ms,
    };
    let human = format!(
        "checked out {} ({}) into `{}` ({downloaded_objects} CAS objects downloaded, {elapsed_ms} ms)\n",
        out.workspace_id, out.base_changeset, out.root_path
    );
    Ok(SuccessOutcome {
        payload: CommandPayload::Checkout(out),
        human,
        ndjson_extra: vec![NdjsonEvent::WorkspaceMaterialized {
            workspace_id,
            base_changeset: changeset_id,
            elapsed_ms,
        }],
    })
}

async fn cmd_status(cwd: &Path, args: &StatusArgs) -> Result<SuccessOutcome> {
    let ctx = WorkspaceContext::load(cwd)?;
    let workspace_id = resolve_workspace_id_existing(
        args.workspace_id.as_deref(),
        cwd,
        &ctx.root_dir,
        ctx.config.workspace_id.as_ref(),
    )?;
    let meta = ctx.load_workspace_meta(&workspace_id)?;
    let handle = meta.to_handle();
    let cas = ctx.open_cas()?;
    let provider = ctx.open_workspace_provider();

    let status = provider.status(&handle, &cas).await?;
    let mut human = format!(
        "workspace {} on {}\n",
        status.workspace_id, status.base_changeset
    );
    if status.dirty.is_empty() {
        human.push_str("nothing to commit, working tree clean\n");
    } else {
        for entry in &status.dirty {
            let _ = writeln!(human, "  {} {}", dirty_kind_code(entry.kind), entry.path);
        }
    }

    Ok(SuccessOutcome {
        payload: CommandPayload::Status(status),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_diff(cwd: &Path, cli: &Cli, args: &DiffArgs) -> Result<SuccessOutcome> {
    if args.base.is_some() || args.target.is_some() {
        let maybe_ctx = WorkspaceContext::load_optional(cwd)?;
        let maybe_cfg = maybe_ctx.as_ref().map(|ctx| &ctx.config);
        let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
        let client = build_client(cli, maybe_cfg)?;

        let base = match &args.base {
            Some(raw) => ChangesetId::from_hex(raw)?,
            None => maybe_cfg
                .and_then(|cfg| cfg.base_changeset)
                .ok_or_else(|| {
                    CliError::InvalidInput("missing `--base` changeset for remote diff".to_owned())
                })?,
        };
        let target = match &args.target {
            Some(raw) => ChangesetId::from_hex(raw)?,
            None => maybe_cfg
                .and_then(|cfg| cfg.base_changeset)
                .ok_or_else(|| {
                    CliError::InvalidInput(
                        "missing `--target` changeset for remote diff".to_owned(),
                    )
                })?,
        };
        let path_prefix = args
            .prefix
            .as_deref()
            .map(CanonicalPath::parse)
            .transpose()?;

        let resp = client
            .diff_changesets(&DiffChangesetsRequest {
                repo,
                base,
                target,
                path_prefix,
            })
            .await?;
        let human = format_human_remote_diff(&resp);
        return Ok(SuccessOutcome {
            payload: CommandPayload::Diff(DiffOutput::Remote(resp)),
            human,
            ndjson_extra: Vec::new(),
        });
    }

    let ctx = WorkspaceContext::load(cwd)?;
    let workspace_id = resolve_workspace_id_existing(
        args.workspace_id.as_deref(),
        cwd,
        &ctx.root_dir,
        ctx.config.workspace_id.as_ref(),
    )?;
    let meta = ctx.load_workspace_meta(&workspace_id)?;
    let handle = meta.to_handle();
    let cas = ctx.open_cas()?;
    let provider = ctx.open_workspace_provider();

    // Populate in-memory ProjectionManifest cache so `before_blob_id` is included on modified files.
    let _ = provider
        .projection_cache()
        .ensure_projected(&meta.root_tree, &cas)
        .await;

    let mut entries = provider.diff_workspace(&handle)?;
    if let Some(prefix_raw) = &args.prefix {
        let prefix = CanonicalPath::parse(prefix_raw)?;
        entries.retain(|entry| entry.path.starts_with_prefix(&prefix));
    }

    let mut human = format!("diff {} ({})\n", handle.workspace_id, handle.base_changeset);
    if entries.is_empty() {
        human.push_str("  (no local changes)\n");
    } else {
        for entry in &entries {
            let before_sz = entry
                .before_size
                .map_or_else(|| "-".to_owned(), |s| s.to_string());
            let after_sz = entry
                .after_size
                .map_or_else(|| "-".to_owned(), |s| s.to_string());
            let _ = writeln!(
                human,
                "  {} {} ({before_sz} -> {after_sz} B)",
                dirty_kind_code(entry.kind),
                entry.path
            );
        }
    }

    Ok(SuccessOutcome {
        payload: CommandPayload::Diff(DiffOutput::Local(LocalDiffOutput {
            workspace_id: handle.workspace_id,
            base_changeset: handle.base_changeset,
            entries,
        })),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_commit(
    cwd: &Path,
    cli: &Cli,
    args: &CommitArgs,
    events: &mut Vec<NdjsonEvent>,
) -> Result<SuccessOutcome> {
    if args.message.trim().is_empty() {
        return Err(CliError::InvalidInput(
            "commit message must not be empty".to_owned(),
        ));
    }

    let ctx = WorkspaceContext::load(cwd)?;
    let repo = resolve_repo(args.repo.as_deref(), &ctx.config)?;
    let actor = resolve_actor(args.actor.as_deref(), &ctx.config)?;
    let workspace_id = resolve_workspace_id_existing(
        args.workspace_id.as_deref(),
        cwd,
        &ctx.root_dir,
        ctx.config.workspace_id.as_ref(),
    )?;
    let meta = ctx.load_workspace_meta(&workspace_id)?;
    let handle = meta.to_handle();
    let cas = ctx.open_cas()?;
    let provider = ctx.open_workspace_provider();

    let status = provider.status(&handle, &cas).await?;
    if status.dirty.is_empty() && !args.allow_empty {
        return Err(CliError::InvalidInput(
            "working tree is clean; nothing to commit (pass `--allow-empty` to force)".to_owned(),
        ));
    }

    let is_initial_empty = ctx.config.base_changeset.is_none()
        && meta.base_changeset == ChangesetId::from_bytes([0u8; 32]);
    let (new_root_tree, uploaded_objects) = build_and_upload_commit_tree(
        cli,
        &ctx,
        &cas,
        &repo,
        &meta,
        &handle,
        &status.dirty,
        is_initial_empty,
        events,
    )
    .await?;

    let update_ref = resolve_commit_update_ref(args, &ctx.config)?;
    let expected_ref_target = if update_ref.is_some() && !is_initial_empty {
        Some(meta.base_changeset)
    } else {
        None
    };
    let deltas = dirty_entries_to_deltas(&status.dirty);
    let client = build_client(cli, Some(&ctx.config))?;
    let resp = client
        .commit(&CommitRequest {
            repo: repo.clone(),
            parents: if is_initial_empty {
                Vec::new()
            } else {
                vec![meta.base_changeset]
            },
            tree: new_root_tree,
            author: actor.clone(),
            message: args.message.clone(),
            deltas,
            update_ref: update_ref.clone(),
            expected_ref_target,
        })
        .await?;

    refresh_workspace_after_commit(
        &ctx,
        &cas,
        &provider,
        &workspace_id,
        &handle,
        &repo,
        &actor,
        &resp.changeset,
        update_ref,
    )
    .await?;

    let human = format_human_commit(&resp);
    let out = CommitOutput {
        changeset: resp.changeset.clone(),
        seq: resp.seq,
        ref_version: resp.ref_version,
        uploaded_objects,
    };
    Ok(SuccessOutcome {
        payload: CommandPayload::Commit(out),
        human,
        ndjson_extra: vec![NdjsonEvent::ChangesetCommitted {
            changeset_id: resp.changeset.id,
            seq: resp.seq,
        }],
    })
}

#[allow(clippy::too_many_arguments)]
async fn build_and_upload_commit_tree(
    cli: &Cli,
    ctx: &WorkspaceContext,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    meta: &PersistedWorkspaceMeta,
    handle: &WorkspaceHandle,
    dirty: &[DirtyEntry],
    is_initial_empty: bool,
    events: &mut Vec<NdjsonEvent>,
) -> Result<(TreeId, usize)> {
    let client = build_client(cli, Some(&ctx.config))?;
    let mut leaves = if is_initial_empty {
        BTreeMap::new()
    } else {
        load_tree_leaves_from_cas(cas, meta.root_tree, Some((&client, repo))).await?
    };

    let ws_root = Path::new(&handle.root_path);
    let mut candidate_sizes: BTreeMap<ObjectId, u64> = BTreeMap::new();
    apply_dirty_entries_to_leaves(cas, ws_root, dirty, &mut leaves, &mut candidate_sizes).await?;

    let snapshot = build_merkle_tree(leaves.into_values())?;
    for tree in snapshot.trees.values() {
        let tree_bytes = tree.canonical_bytes()?;
        let tree_len = u64::try_from(tree_bytes.len()).unwrap_or(u64::MAX);
        let tree_id = cas.put_tree(tree).await?;
        candidate_sizes.insert(ObjectId::Tree(tree_id), tree_len);
    }

    let uploaded = upload_missing_objects(&client, cas, repo, &candidate_sizes, events).await?;
    Ok((snapshot.root, uploaded))
}

fn resolve_commit_update_ref(
    args: &CommitArgs,
    config: &WorkspaceConfig,
) -> Result<Option<RefName>> {
    if args.no_update_ref {
        Ok(None)
    } else if let Some(raw_ref) = &args.ref_name {
        Ok(Some(RefName::parse(raw_ref)?))
    } else {
        Ok(config.branch.clone())
    }
}

fn dirty_entries_to_deltas(dirty: &[DirtyEntry]) -> Vec<PathDelta> {
    dirty
        .iter()
        .map(|entry| PathDelta {
            path: entry.path.clone(),
            kind: match entry.kind {
                DirtyEntryKind::Added => DeltaKind::Added,
                DirtyEntryKind::Modified => DeltaKind::Modified,
                DirtyEntryKind::Deleted => DeltaKind::Deleted,
            },
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn refresh_workspace_after_commit(
    ctx: &WorkspaceContext,
    cas: &LocalNvmeCas,
    provider: &LocalWorkspaceProvider,
    workspace_id: &WorkspaceId,
    handle: &WorkspaceHandle,
    repo: &RepoId,
    actor: &ActorId,
    changeset: &Changeset,
    update_ref: Option<RefName>,
) -> Result<()> {
    let existing_meta = ctx.load_workspace_meta(workspace_id).ok();
    let dest_hint =
        if Path::new(&handle.root_path) == ctx.workspaces_dir.join(workspace_id.as_str()) {
            None
        } else {
            Some(handle.root_path.clone())
        };
    let existing_sparse = existing_meta.as_ref().map_or_else(
        || ctx.config.sparse_prefixes.clone(),
        |meta| meta.sparse_prefixes.clone(),
    );
    let _ = refresh_workspace_atomically(RefreshWorkspaceParams {
        ctx,
        provider,
        cas,
        existing_meta: existing_meta.as_ref(),
        workspace_id,
        repo,
        actor,
        changeset: changeset.id,
        root_tree: changeset.tree,
        sparse_prefixes: &existing_sparse,
        destination_hint: dest_hint,
    })
    .await?;

    let mut updated_cfg = ctx.config.clone();
    updated_cfg.repo = Some(repo.clone());
    updated_cfg.actor = Some(actor.clone());
    if let Some(branch) = update_ref {
        updated_cfg.branch = Some(branch);
    }
    updated_cfg.workspace_id = Some(workspace_id.clone());
    updated_cfg.base_changeset = Some(changeset.id);
    updated_cfg.root_tree = Some(changeset.tree);
    updated_cfg.sparse_prefixes = existing_sparse;
    updated_cfg.save(&ctx.config_path)
}

async fn cmd_land(
    cwd: &Path,
    cli: &Cli,
    args: &LandArgs,
    _events: &mut Vec<NdjsonEvent>,
) -> Result<SuccessOutcome> {
    let maybe_ctx = WorkspaceContext::load_optional(cwd)?;
    let maybe_cfg = maybe_ctx.as_ref().map(|ctx| &ctx.config);
    let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
    let actor = resolve_actor_optional(args.actor.as_deref(), maybe_cfg)?;
    let target_ref = match &args.target_ref {
        Some(raw) => RefName::parse(raw)?,
        None => maybe_cfg
            .and_then(|cfg| cfg.branch.clone())
            .unwrap_or(RefName::parse("refs/heads/main")?),
    };
    let changeset = match &args.changeset {
        Some(raw) => ChangesetId::from_hex(raw)?,
        None => maybe_cfg
            .and_then(|cfg| cfg.base_changeset)
            .ok_or_else(|| {
                CliError::InvalidInput(
                    "missing `--changeset` (no active base_changeset)".to_owned(),
                )
            })?,
    };
    let expected_head = args
        .expected_head
        .as_deref()
        .map(ChangesetId::from_hex)
        .transpose()?;

    let client = build_client(cli, maybe_cfg)?;
    match client
        .land(&LandRequest {
            repo,
            changeset,
            target_ref: target_ref.clone(),
            author: actor,
            expected_head,
        })
        .await?
    {
        LandResponse::Landed {
            head,
            ref_version,
            seq,
        } => {
            let human = format!(
                "landed onto `{target_ref}` -> {head} (ref_version {ref_version}, seq {seq})\n"
            );
            let out = LandOutput {
                target_ref,
                head,
                ref_version,
                seq,
            };
            Ok(SuccessOutcome {
                payload: CommandPayload::Land(out),
                human,
                ndjson_extra: vec![NdjsonEvent::ChangesetCommitted {
                    changeset_id: head,
                    seq,
                }],
            })
        }
        LandResponse::Conflicts {
            current_head,
            conflicts,
        } => Err(CliError::LandConflict {
            target_ref,
            current_head,
            conflicts,
        }),
    }
}

struct SyncParams {
    repo: RepoId,
    actor: ActorId,
    target_ref: RefName,
    workspace_id: WorkspaceId,
    sparse_prefixes: Vec<CanonicalPath>,
}

impl SyncParams {
    fn resolve(
        cwd: &Path,
        ctx: &WorkspaceContext,
        args: &SyncArgs,
        existing_meta: Option<&PersistedWorkspaceMeta>,
    ) -> Result<Self> {
        let repo = resolve_repo(args.repo.as_deref(), &ctx.config)?;
        let actor = resolve_actor(args.actor.as_deref(), &ctx.config)?;
        let target_ref = match &args.ref_name {
            Some(raw) => RefName::parse(raw)?,
            None => ctx
                .config
                .branch
                .clone()
                .unwrap_or(RefName::parse("refs/heads/main")?),
        };
        let workspace_id = resolve_workspace_id(
            args.workspace_id.as_deref(),
            cwd,
            &ctx.root_dir,
            ctx.config.workspace_id.as_ref(),
        )?;
        let sparse_prefixes = if args.sparse.is_empty() {
            existing_meta.map_or_else(
                || ctx.config.sparse_prefixes.clone(),
                |meta| meta.sparse_prefixes.clone(),
            )
        } else {
            parse_canonical_paths(&args.sparse)?
        };
        Ok(Self {
            repo,
            actor,
            target_ref,
            workspace_id,
            sparse_prefixes,
        })
    }
}

async fn cmd_sync(
    cwd: &Path,
    cli: &Cli,
    args: &SyncArgs,
    events: &mut Vec<NdjsonEvent>,
) -> Result<SuccessOutcome> {
    let ctx = WorkspaceContext::load(cwd)?;
    let requested_ws_id = resolve_workspace_id(
        args.workspace_id.as_deref(),
        cwd,
        &ctx.root_dir,
        ctx.config.workspace_id.as_ref(),
    )?;
    let existing_meta = if ctx.workspace_exists(&requested_ws_id) {
        Some(ctx.load_workspace_meta(&requested_ws_id)?)
    } else {
        None
    };
    let params = SyncParams::resolve(cwd, &ctx, args, existing_meta.as_ref())?;
    let client = build_client(cli, Some(&ctx.config))?;
    let head = resolve_ref_head(&client, &params.repo, &params.target_ref).await?;
    let cas = ctx.open_cas()?;
    let provider = ctx.open_workspace_provider();

    if let Some(meta) = &existing_meta
        && meta.base_changeset == head
        && params.sparse_prefixes == meta.sparse_prefixes
    {
        return Ok(build_up_to_date_sync_outcome(
            params.repo,
            params.target_ref,
            params.workspace_id,
            meta,
        ));
    }

    ensure_sync_workspace_clean(
        &provider,
        &cas,
        existing_meta.as_ref(),
        &params.workspace_id,
        args.force,
    )
    .await?;

    let stored = client.get_changeset(&params.repo, &head).await?;
    let mut downloaded_objects = sync_tree_from_server(
        &client,
        &cas,
        &params.repo,
        stored.changeset.tree,
        &params.sparse_prefixes,
        events,
    )
    .await?;

    let (handle, elapsed_ms) = rematerialize_synced_workspace(
        &ctx,
        &provider,
        &cas,
        &client,
        existing_meta.as_ref(),
        &params.workspace_id,
        &params.repo,
        &params.actor,
        head,
        stored.changeset.tree,
        &params.sparse_prefixes,
        events,
        &mut downloaded_objects,
    )
    .await?;

    save_synced_config(
        &ctx,
        &params.repo,
        &params.actor,
        &params.target_ref,
        &params.workspace_id,
        head,
        stored.changeset.tree,
        params.sparse_prefixes,
    )?;

    let human = format!(
        "synced `{}` on `{}` to {head} ({downloaded_objects} CAS objects downloaded)\n",
        params.workspace_id, params.target_ref
    );
    let out = SyncOutput {
        repo: params.repo,
        target_ref: params.target_ref,
        workspace_id: params.workspace_id.clone(),
        previous_changeset: existing_meta.map(|m| m.base_changeset),
        head_changeset: head,
        root_tree: stored.changeset.tree,
        root_path: handle.root_path,
        updated: true,
        downloaded_objects,
    };
    Ok(SuccessOutcome {
        payload: CommandPayload::Sync(out),
        human,
        ndjson_extra: vec![NdjsonEvent::WorkspaceMaterialized {
            workspace_id: params.workspace_id,
            base_changeset: head,
            elapsed_ms,
        }],
    })
}

#[allow(clippy::too_many_arguments)]
async fn rematerialize_synced_workspace(
    ctx: &WorkspaceContext,
    provider: &LocalWorkspaceProvider,
    cas: &LocalNvmeCas,
    client: &DvalinClient,
    existing_meta: Option<&PersistedWorkspaceMeta>,
    workspace_id: &WorkspaceId,
    repo: &RepoId,
    actor: &ActorId,
    head: ChangesetId,
    root_tree: TreeId,
    sparse_prefixes: &[CanonicalPath],
    events: &mut Vec<NdjsonEvent>,
    downloaded_objects: &mut usize,
) -> Result<(WorkspaceHandle, u64)> {
    let dest_hint = existing_meta.and_then(|meta| {
        if meta.root_path == ctx.workspaces_dir.join(workspace_id.as_str()) {
            None
        } else {
            Some(meta.root_path.to_string_lossy().into_owned())
        }
    });
    materialize_or_refresh_with_sparse_compat(
        SparseMaterializeContext {
            ctx,
            provider,
            cas,
            client: Some(client),
            repo,
            actor,
            workspace_id,
            existing_meta,
            changeset: head,
            root_tree,
            sparse_prefixes,
            destination_hint: dest_hint,
        },
        events,
        downloaded_objects,
    )
    .await
}

struct SparseMaterializeContext<'a> {
    ctx: &'a WorkspaceContext,
    provider: &'a LocalWorkspaceProvider,
    cas: &'a LocalNvmeCas,
    client: Option<&'a DvalinClient>,
    repo: &'a RepoId,
    actor: &'a ActorId,
    workspace_id: &'a WorkspaceId,
    existing_meta: Option<&'a PersistedWorkspaceMeta>,
    changeset: ChangesetId,
    root_tree: TreeId,
    sparse_prefixes: &'a [CanonicalPath],
    destination_hint: Option<String>,
}

async fn materialize_or_refresh_with_sparse_compat(
    params: SparseMaterializeContext<'_>,
    events: &mut Vec<NdjsonEvent>,
    downloaded_objects: &mut usize,
) -> Result<(WorkspaceHandle, u64)> {
    let first_attempt = refresh_workspace_atomically(RefreshWorkspaceParams {
        ctx: params.ctx,
        provider: params.provider,
        cas: params.cas,
        existing_meta: params.existing_meta,
        workspace_id: params.workspace_id,
        repo: params.repo,
        actor: params.actor,
        changeset: params.changeset,
        root_tree: params.root_tree,
        sparse_prefixes: params.sparse_prefixes,
        destination_hint: params.destination_hint.clone(),
    })
    .await;

    match first_attempt {
        Ok(res) => Ok(res),
        Err(CliError::Core(DvalinError::NotFound { .. }))
            if !params.sparse_prefixes.is_empty() && params.client.is_some() =>
        {
            if let Some(client) = params.client {
                // Compatibility bridge for workspace backends whose ProjectionCache still reads all
                // non-sparse blobs during sparse materialization.
                *downloaded_objects += sync_tree_from_server(
                    client,
                    params.cas,
                    params.repo,
                    params.root_tree,
                    &[],
                    events,
                )
                .await?;
            }
            refresh_workspace_atomically(RefreshWorkspaceParams {
                ctx: params.ctx,
                provider: params.provider,
                cas: params.cas,
                existing_meta: params.existing_meta,
                workspace_id: params.workspace_id,
                repo: params.repo,
                actor: params.actor,
                changeset: params.changeset,
                root_tree: params.root_tree,
                sparse_prefixes: params.sparse_prefixes,
                destination_hint: params.destination_hint,
            })
            .await
        }
        Err(err) => Err(err),
    }
}

struct RefreshWorkspaceParams<'a> {
    ctx: &'a WorkspaceContext,
    provider: &'a LocalWorkspaceProvider,
    cas: &'a LocalNvmeCas,
    existing_meta: Option<&'a PersistedWorkspaceMeta>,
    workspace_id: &'a WorkspaceId,
    repo: &'a RepoId,
    actor: &'a ActorId,
    changeset: ChangesetId,
    root_tree: TreeId,
    sparse_prefixes: &'a [CanonicalPath],
    destination_hint: Option<String>,
}

struct WorkspaceBackupPaths {
    target_dir: PathBuf,
    backup_dir: PathBuf,
    moved_dir: bool,
    idx_path: PathBuf,
    backup_idx: PathBuf,
    moved_idx: bool,
    meta_path: PathBuf,
    backup_meta: PathBuf,
    moved_meta: bool,
}

async fn refresh_workspace_atomically(
    params: RefreshWorkspaceParams<'_>,
) -> Result<(WorkspaceHandle, u64)> {
    let target_req = MaterializeRequest {
        workspace_id: params.workspace_id.clone(),
        repo: params.repo.clone(),
        owner: params.actor.clone(),
        changeset: params.changeset,
        root_tree: params.root_tree,
        sparse_prefixes: params.sparse_prefixes.to_vec(),
        destination_hint: params.destination_hint.clone(),
    };

    let Some(old_meta) = params.existing_meta else {
        let started = Instant::now();
        let handle = params.provider.materialize(target_req, params.cas).await?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        return Ok((handle, elapsed_ms));
    };

    let seq = REFRESH_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let staging_ws_id = WorkspaceId::parse(&format!("dvalin-stage-{pid}-{seq}"))?;
    let target_dest = params.destination_hint.as_ref().map_or_else(
        || params.ctx.workspaces_dir.join(params.workspace_id.as_str()),
        PathBuf::from,
    );
    let staging_dir = sibling_temp_workspace_path(&target_dest, "stage", pid, seq);
    let stage_req = MaterializeRequest {
        workspace_id: staging_ws_id.clone(),
        repo: params.repo.clone(),
        owner: params.actor.clone(),
        changeset: params.changeset,
        root_tree: params.root_tree,
        sparse_prefixes: params.sparse_prefixes.to_vec(),
        destination_hint: Some(staging_dir.to_string_lossy().into_owned()),
    };

    let started = Instant::now();
    if let Err(err) = params.provider.materialize(stage_req, params.cas).await {
        let _ = params.provider.destroy(&staging_ws_id).await;
        remove_dir_if_exists_best_effort(&staging_dir);
        return Err(err.into());
    }

    if old_meta.backend == WorkspaceBackendKind::LinuxOverlayFs {
        let _ = params.provider.destroy(&staging_ws_id).await;
        remove_dir_if_exists_best_effort(&staging_dir);
        params.provider.destroy(params.workspace_id).await?;
        let handle = params.provider.materialize(target_req, params.cas).await?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        return Ok((handle, elapsed_ms));
    }

    let mut backup = match backup_existing_workspace(
        params.ctx,
        params.workspace_id,
        &old_meta.root_path,
        pid,
        seq,
    ) {
        Ok(b) => b,
        Err(err) => {
            let _ = params.provider.destroy(&staging_ws_id).await;
            remove_dir_if_exists_best_effort(&staging_dir);
            return Err(err);
        }
    };

    if let Err(err) = params.provider.destroy(params.workspace_id).await {
        restore_backed_up_workspace(&mut backup);
        let _ = params.provider.destroy(&staging_ws_id).await;
        remove_dir_if_exists_best_effort(&staging_dir);
        return Err(err.into());
    }

    match params.provider.materialize(target_req, params.cas).await {
        Ok(handle) => {
            cleanup_backup_workspace(&backup);
            let _ = params.provider.destroy(&staging_ws_id).await;
            remove_dir_if_exists_best_effort(&staging_dir);
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            Ok((handle, elapsed_ms))
        }
        Err(err) => {
            let _ = params.provider.destroy(params.workspace_id).await;
            remove_dir_if_exists_best_effort(&target_dest);
            restore_backed_up_workspace(&mut backup);
            let _ = params.provider.destroy(&staging_ws_id).await;
            remove_dir_if_exists_best_effort(&staging_dir);
            Err(err.into())
        }
    }
}

fn sibling_temp_workspace_path(target: &Path, kind: &str, pid: u32, seq: u64) -> PathBuf {
    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("workspace");
    target.with_file_name(format!(".dvalin-{kind}-{base_name}-{pid}-{seq}"))
}

fn backup_existing_workspace(
    ctx: &WorkspaceContext,
    workspace_id: &WorkspaceId,
    old_root_path: &Path,
    pid: u32,
    seq: u64,
) -> Result<WorkspaceBackupPaths> {
    let state_dir = ctx.state_dir();
    let idx_path = state_dir.join(format!("{workspace_id}.idx"));
    let meta_path = ctx.meta_path(workspace_id);
    let mut backup = WorkspaceBackupPaths {
        target_dir: old_root_path.to_path_buf(),
        backup_dir: sibling_temp_workspace_path(old_root_path, "bak", pid, seq),
        moved_dir: false,
        idx_path: idx_path.clone(),
        backup_idx: state_dir.join(format!(".{workspace_id}.idx.bak.{pid}.{seq}")),
        moved_idx: false,
        meta_path: meta_path.clone(),
        backup_meta: state_dir.join(format!(".{workspace_id}.meta.json.bak.{pid}.{seq}")),
        moved_meta: false,
    };

    if backup.target_dir.exists() {
        if let Err(err) = fs::rename(&backup.target_dir, &backup.backup_dir) {
            return Err(CliError::io_path(&backup.target_dir, err));
        }
        backup.moved_dir = true;
    }

    if backup.idx_path.exists() {
        if let Err(err) = fs::rename(&backup.idx_path, &backup.backup_idx) {
            restore_backed_up_workspace(&mut backup);
            return Err(CliError::io_path(&backup.idx_path, err));
        }
        backup.moved_idx = true;
    }

    if backup.meta_path.exists() {
        if let Err(err) = fs::rename(&backup.meta_path, &backup.backup_meta) {
            restore_backed_up_workspace(&mut backup);
            return Err(CliError::io_path(&backup.meta_path, err));
        }
        backup.moved_meta = true;
    }

    Ok(backup)
}

fn restore_backed_up_workspace(backup: &mut WorkspaceBackupPaths) {
    if backup.moved_meta && backup.backup_meta.exists() {
        let _ = fs::rename(&backup.backup_meta, &backup.meta_path);
        backup.moved_meta = false;
    }
    if backup.moved_idx && backup.backup_idx.exists() {
        let _ = fs::rename(&backup.backup_idx, &backup.idx_path);
        backup.moved_idx = false;
    }
    if backup.moved_dir && backup.backup_dir.exists() {
        remove_dir_if_exists_best_effort(&backup.target_dir);
        let _ = fs::rename(&backup.backup_dir, &backup.target_dir);
        backup.moved_dir = false;
    }
}

fn cleanup_backup_workspace(backup: &WorkspaceBackupPaths) {
    if backup.moved_meta {
        let _ = fs::remove_file(&backup.backup_meta);
    }
    if backup.moved_idx {
        let _ = fs::remove_file(&backup.backup_idx);
    }
    if backup.moved_dir {
        remove_dir_if_exists_best_effort(&backup.backup_dir);
    }
}

fn remove_dir_if_exists_best_effort(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn build_up_to_date_sync_outcome(
    repo: RepoId,
    target_ref: RefName,
    workspace_id: WorkspaceId,
    meta: &PersistedWorkspaceMeta,
) -> SuccessOutcome {
    let head = meta.base_changeset;
    let human = format!("workspace {workspace_id} already up to date at {head} ({target_ref})\n");
    let out = SyncOutput {
        repo,
        target_ref,
        workspace_id,
        previous_changeset: Some(head),
        head_changeset: head,
        root_tree: meta.root_tree,
        root_path: meta.root_path.to_string_lossy().into_owned(),
        updated: false,
        downloaded_objects: 0,
    };
    SuccessOutcome {
        payload: CommandPayload::Sync(out),
        human,
        ndjson_extra: vec![NdjsonEvent::Diagnostic {
            level: "info".to_owned(),
            message: format!("already up to date at {head}"),
        }],
    }
}

async fn ensure_sync_workspace_clean(
    provider: &LocalWorkspaceProvider,
    cas: &LocalNvmeCas,
    existing_meta: Option<&PersistedWorkspaceMeta>,
    workspace_id: &WorkspaceId,
    force: bool,
) -> Result<()> {
    if let Some(meta) = existing_meta
        && !force
    {
        let handle = meta.to_handle();
        let status = provider.status(&handle, cas).await?;
        if !status.dirty.is_empty() {
            return Err(CliError::Conflict(format!(
                "workspace `{workspace_id}` has {} uncommitted edit(s); commit or pass `--force` before sync",
                status.dirty.len()
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn save_synced_config(
    ctx: &WorkspaceContext,
    repo: &RepoId,
    actor: &ActorId,
    target_ref: &RefName,
    workspace_id: &WorkspaceId,
    head: ChangesetId,
    root_tree: TreeId,
    sparse_prefixes: Vec<CanonicalPath>,
) -> Result<()> {
    let mut updated_cfg = ctx.config.clone();
    updated_cfg.repo = Some(repo.clone());
    updated_cfg.actor = Some(actor.clone());
    updated_cfg.branch = Some(target_ref.clone());
    updated_cfg.workspace_id = Some(workspace_id.clone());
    updated_cfg.base_changeset = Some(head);
    updated_cfg.root_tree = Some(root_tree);
    updated_cfg.sparse_prefixes = sparse_prefixes;
    updated_cfg.save(&ctx.config_path)
}

async fn cmd_workspace(
    cwd: &Path,
    cli: &Cli,
    sub: &WorkspaceCommand,
    events: &mut Vec<NdjsonEvent>,
) -> Result<SuccessOutcome> {
    let ctx = WorkspaceContext::load(cwd)?;
    match sub {
        WorkspaceCommand::List => {
            let summaries = ctx.list_workspaces()?;
            let mut human = String::new();
            if summaries.is_empty() {
                human.push_str("no local workspaces\n");
            } else {
                for ws in &summaries {
                    let marker = if ws.active { "*" } else { " " };
                    let _ = writeln!(
                        human,
                        "{marker} {}  {}  {}",
                        ws.workspace_id,
                        ws.base_changeset,
                        ws.root_path.display()
                    );
                }
            }
            Ok(SuccessOutcome {
                payload: CommandPayload::WorkspaceList(WorkspaceListOutput {
                    workspaces: summaries,
                }),
                human,
                ndjson_extra: Vec::new(),
            })
        }
        WorkspaceCommand::Create(args) => cmd_workspace_create(&ctx, cli, args, events).await,
        WorkspaceCommand::Prune(args) => cmd_workspace_prune(&ctx, args).await,
    }
}

async fn cmd_workspace_create(
    ctx: &WorkspaceContext,
    cli: &Cli,
    args: &WorkspaceCreateArgs,
    events: &mut Vec<NdjsonEvent>,
) -> Result<SuccessOutcome> {
    let raw_id = args
        .workspace_id
        .as_deref()
        .or(args.workspace_id_flag.as_deref())
        .ok_or_else(|| CliError::InvalidInput("missing workspace identifier".to_owned()))?;
    let workspace_id = WorkspaceId::parse(raw_id)?;
    let repo = resolve_repo(args.repo.as_deref(), &ctx.config)?;
    let actor = resolve_actor(args.actor.as_deref(), &ctx.config)?;
    let sparse_prefixes = if args.sparse.is_empty() {
        ctx.config.sparse_prefixes.clone()
    } else {
        parse_canonical_paths(&args.sparse)?
    };
    let cas = ctx.open_cas()?;
    let provider = ctx.open_workspace_provider();

    let (changeset_id, root_tree, mut downloaded_objects, client_opt) =
        resolve_workspace_create_target(ctx, cli, &cas, &repo, args, &sparse_prefixes, events)
            .await?;

    let dest_hint = args
        .dest
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    let (handle, elapsed_ms) = materialize_or_refresh_with_sparse_compat(
        SparseMaterializeContext {
            ctx,
            provider: &provider,
            cas: &cas,
            client: client_opt.as_ref(),
            repo: &repo,
            actor: &actor,
            workspace_id: &workspace_id,
            existing_meta: None,
            changeset: changeset_id,
            root_tree,
            sparse_prefixes: &sparse_prefixes,
            destination_hint: dest_hint,
        },
        events,
        &mut downloaded_objects,
    )
    .await?;

    if args.activate || ctx.config.workspace_id.is_none() {
        let mut updated = ctx.config.clone();
        updated.repo = Some(repo.clone());
        updated.actor = Some(actor);
        updated.workspace_id = Some(workspace_id.clone());
        if changeset_id != ChangesetId::from_bytes([0u8; 32]) {
            updated.base_changeset = Some(changeset_id);
            updated.root_tree = Some(root_tree);
        }
        updated.save(&ctx.config_path)?;
    }

    let out = CheckoutOutput {
        repo,
        workspace_id: workspace_id.clone(),
        base_changeset: changeset_id,
        root_tree,
        root_path: handle.root_path.clone(),
        backend: handle.backend,
        sparse_prefixes,
        downloaded_objects,
        elapsed_ms,
    };
    let human = format!(
        "created workspace `{}` at `{}` ({elapsed_ms} ms)\n",
        out.workspace_id, out.root_path
    );
    Ok(SuccessOutcome {
        payload: CommandPayload::Checkout(out),
        human,
        ndjson_extra: vec![NdjsonEvent::WorkspaceMaterialized {
            workspace_id,
            base_changeset: changeset_id,
            elapsed_ms,
        }],
    })
}

async fn resolve_workspace_create_target(
    ctx: &WorkspaceContext,
    cli: &Cli,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    args: &WorkspaceCreateArgs,
    sparse_prefixes: &[CanonicalPath],
    events: &mut Vec<NdjsonEvent>,
) -> Result<(ChangesetId, TreeId, usize, Option<DvalinClient>)> {
    if args.ref_name.is_some() || args.changeset.is_some() {
        let client = build_client(cli, Some(&ctx.config))?;
        let (_, target_cs) = resolve_checkout_target(
            &client,
            repo,
            args.ref_name.as_deref(),
            args.changeset.as_deref(),
            ctx.config.branch.as_ref(),
        )
        .await?;
        let stored = client.get_changeset(repo, &target_cs).await?;
        let downloaded = sync_tree_from_server(
            &client,
            cas,
            repo,
            stored.changeset.tree,
            sparse_prefixes,
            events,
        )
        .await?;
        return Ok((target_cs, stored.changeset.tree, downloaded, Some(client)));
    }
    if let (Some(cs), Some(tree)) = (ctx.config.base_changeset, ctx.config.root_tree) {
        return Ok((cs, tree, 0, None));
    }
    if let Some(server) = resolve_server_url_optional(cli, Some(&ctx.config)) {
        let client = DvalinClient::new(
            DvalinClientConfig::new(server)
                .with_token(resolve_token(cli, Some(&ctx.config)))
                .with_ca_cert_path(resolve_ca_cert(cli, Some(&ctx.config))),
        )?;
        let (_, target_cs) =
            resolve_checkout_target(&client, repo, None, None, ctx.config.branch.as_ref()).await?;
        let stored = client.get_changeset(repo, &target_cs).await?;
        let downloaded = sync_tree_from_server(
            &client,
            cas,
            repo,
            stored.changeset.tree,
            sparse_prefixes,
            events,
        )
        .await?;
        return Ok((target_cs, stored.changeset.tree, downloaded, Some(client)));
    }
    let empty_tree = Tree::new();
    let empty_tree_id = cas.put_tree(&empty_tree).await?;
    Ok((ChangesetId::from_bytes([0u8; 32]), empty_tree_id, 0, None))
}

async fn cmd_workspace_prune(
    ctx: &WorkspaceContext,
    args: &WorkspacePruneArgs,
) -> Result<SuccessOutcome> {
    let provider = ctx.open_workspace_provider();
    let summaries = ctx.list_workspaces()?;

    let mut targets: BTreeSet<WorkspaceId> = BTreeSet::new();
    for raw in args
        .workspace_ids
        .iter()
        .chain(args.workspace_id_flags.iter())
    {
        targets.insert(WorkspaceId::parse(raw)?);
    }

    let mut pruned = Vec::new();
    let mut kept = Vec::new();
    let mut cleared_active = false;

    if targets.is_empty() {
        for ws in summaries {
            let should_prune = args.all || !ws.active || !ws.root_path.is_dir();
            if should_prune {
                provider.destroy(&ws.workspace_id).await?;
                if ws.active {
                    cleared_active = true;
                }
                pruned.push(ws.workspace_id);
            } else {
                kept.push(ws.workspace_id);
            }
        }
    } else {
        for ws_id in targets {
            if !ctx.workspace_exists(&ws_id) {
                return Err(CliError::NotFound(format!("workspace `{ws_id}` not found")));
            }
            provider.destroy(&ws_id).await?;
            if ctx.config.workspace_id.as_ref() == Some(&ws_id) {
                cleared_active = true;
            }
            pruned.push(ws_id);
        }
        for ws in summaries {
            if !pruned.contains(&ws.workspace_id) {
                kept.push(ws.workspace_id);
            }
        }
    }

    if cleared_active {
        let mut updated = ctx.config.clone();
        updated.workspace_id = None;
        updated.save(&ctx.config_path)?;
    }

    let human = format!(
        "pruned {} workspace(s), kept {} workspace(s)\n",
        pruned.len(),
        kept.len()
    );
    Ok(SuccessOutcome {
        payload: CommandPayload::WorkspacePrune(WorkspacePruneOutput { pruned, kept }),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_query(cwd: &Path, cli: &Cli, sub: &QueryCommand) -> Result<SuccessOutcome> {
    // Strictly checkout-free: only reads `.dvalin/config.json` as optional defaults if present.
    let maybe_ctx = WorkspaceContext::load_optional(cwd)?;
    let maybe_cfg = maybe_ctx.as_ref().map(|ctx| &ctx.config);
    let client = build_client(cli, maybe_cfg)?;

    match sub {
        QueryCommand::Read(args) => cmd_query_read(&client, maybe_cfg, args).await,
        QueryCommand::Tree(args) => cmd_query_tree(&client, maybe_cfg, args).await,
        QueryCommand::Diff(args) => cmd_query_diff(&client, maybe_cfg, args).await,
        QueryCommand::History(args) => cmd_query_history(&client, maybe_cfg, args).await,
        QueryCommand::Blame(args) => cmd_query_blame(&client, maybe_cfg, args).await,
        QueryCommand::Affected(args) => cmd_query_affected(&client, maybe_cfg, args).await,
    }
}

async fn cmd_query_read(
    client: &DvalinClient,
    maybe_cfg: Option<&WorkspaceConfig>,
    args: &QueryReadArgs,
) -> Result<SuccessOutcome> {
    let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
    let changeset = resolve_query_changeset(
        client,
        &repo,
        args.changeset.as_deref(),
        args.ref_name.as_deref(),
        maybe_cfg,
    )
    .await?;
    let path_raw = args
        .path
        .as_deref()
        .or(args.path_pos.as_deref())
        .ok_or_else(|| CliError::InvalidInput("missing `--path`".to_owned()))?;
    let path = CanonicalPath::parse(path_raw)?;
    let resp = client
        .read_file(&ReadFileRequest {
            repo,
            changeset,
            path,
            offset: args.offset,
            limit_bytes: args.limit_bytes,
        })
        .await?;
    let human = format_human_read_file(&resp);
    Ok(SuccessOutcome {
        payload: CommandPayload::QueryRead(resp),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_query_tree(
    client: &DvalinClient,
    maybe_cfg: Option<&WorkspaceConfig>,
    args: &QueryTreeArgs,
) -> Result<SuccessOutcome> {
    let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
    let changeset = resolve_query_changeset(
        client,
        &repo,
        args.changeset.as_deref(),
        args.ref_name.as_deref(),
        maybe_cfg,
    )
    .await?;
    let directory = args.dir.as_deref().map(CanonicalPath::parse).transpose()?;
    let resp = client
        .list_tree(&ListTreeRequest {
            repo,
            changeset,
            directory,
            recursive: args.recursive,
        })
        .await?;
    let human = format_human_list_tree(&resp);
    Ok(SuccessOutcome {
        payload: CommandPayload::QueryTree(resp),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_query_diff(
    client: &DvalinClient,
    maybe_cfg: Option<&WorkspaceConfig>,
    args: &QueryDiffArgs,
) -> Result<SuccessOutcome> {
    let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
    let base = ChangesetId::from_hex(&args.base)?;
    let target = ChangesetId::from_hex(&args.target)?;
    let path_prefix = args
        .prefix
        .as_deref()
        .map(CanonicalPath::parse)
        .transpose()?;
    let resp = client
        .diff_changesets(&DiffChangesetsRequest {
            repo,
            base,
            target,
            path_prefix,
        })
        .await?;
    let human = format_human_remote_diff(&resp);
    Ok(SuccessOutcome {
        payload: CommandPayload::QueryDiff(resp),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_query_history(
    client: &DvalinClient,
    maybe_cfg: Option<&WorkspaceConfig>,
    args: &QueryHistoryArgs,
) -> Result<SuccessOutcome> {
    let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
    let head = resolve_query_changeset(
        client,
        &repo,
        args.head.as_deref(),
        args.ref_name.as_deref(),
        maybe_cfg,
    )
    .await?;
    let resp = client
        .log_history(&LogHistoryRequest {
            repo,
            head,
            limit: args.limit,
        })
        .await?;
    let human = format_human_history(&resp);
    Ok(SuccessOutcome {
        payload: CommandPayload::QueryHistory(resp),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_query_blame(
    client: &DvalinClient,
    maybe_cfg: Option<&WorkspaceConfig>,
    args: &QueryBlameArgs,
) -> Result<SuccessOutcome> {
    let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
    let head = resolve_query_changeset(
        client,
        &repo,
        args.head.as_deref(),
        args.ref_name.as_deref(),
        maybe_cfg,
    )
    .await?;
    let path_raw = args
        .path
        .as_deref()
        .or(args.path_pos.as_deref())
        .ok_or_else(|| CliError::InvalidInput("missing `--path`".to_owned()))?;
    let path = CanonicalPath::parse(path_raw)?;
    let resp = client
        .blame_path(&BlamePathRequest {
            repo,
            head,
            path,
            limit: args.limit,
        })
        .await?;
    let human = format_human_blame(&resp);
    Ok(SuccessOutcome {
        payload: CommandPayload::QueryBlame(resp),
        human,
        ndjson_extra: Vec::new(),
    })
}

async fn cmd_query_affected(
    client: &DvalinClient,
    maybe_cfg: Option<&WorkspaceConfig>,
    args: &QueryAffectedArgs,
) -> Result<SuccessOutcome> {
    let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
    let base = args
        .base
        .as_deref()
        .map(ChangesetId::from_hex)
        .transpose()?;
    let candidate = ChangesetId::from_hex(&args.candidate)?;
    let resp = client
        .affected_paths(&AffectedPathsRequest {
            repo,
            base,
            candidate,
        })
        .await?;
    let human = format_human_affected(&resp);
    Ok(SuccessOutcome {
        payload: CommandPayload::QueryAffected(resp),
        human,
        ndjson_extra: Vec::new(),
    })
}

fn cmd_auth(cwd: &Path, sub: &AuthCommand) -> Result<SuccessOutcome> {
    match sub {
        AuthCommand::Keygen(args) => cmd_auth_keygen(cwd, args),
        AuthCommand::Pubkey(args) => cmd_auth_pubkey(cwd, args),
        AuthCommand::TokenSign(args) => cmd_auth_token_sign(cwd, args),
    }
}

fn cmd_auth_keygen(cwd: &Path, args: &AuthKeygenArgs) -> Result<SuccessOutcome> {
    let out_path = args
        .out
        .clone()
        .unwrap_or_else(|| dvalin_dir(cwd).join("id_ed25519.json"));
    let out_path = resolve_relative_to_cwd(cwd, &out_path);
    if !args.force
        && let Ok(meta) = fs::metadata(&out_path)
        && meta.len() > 0
    {
        return Err(CliError::Conflict(format!(
            "key file `{}` already exists (pass `--force` to overwrite)",
            out_path.display()
        )));
    }
    let public_key = generate_keypair_file(&out_path)?;
    let human = format!(
        "generated Ed25519 keypair at `{}`\npublic_key: {}\n",
        out_path.display(),
        public_key.to_hex()
    );
    Ok(SuccessOutcome {
        payload: CommandPayload::AuthKeygen(AuthKeygenOutput {
            key_path: out_path,
            public_key,
        }),
        human,
        ndjson_extra: Vec::new(),
    })
}

fn cmd_auth_pubkey(cwd: &Path, args: &AuthPubkeyArgs) -> Result<SuccessOutcome> {
    let key_path = args
        .key
        .as_ref()
        .or(args.key_pos.as_ref())
        .ok_or_else(|| CliError::InvalidInput("missing `--key` path".to_owned()))?;
    let key_path = resolve_relative_to_cwd(cwd, key_path);
    let hex_pub = load_public_key_hex(&key_path)?;
    let public_key = Ed25519PublicKey::from_hex(&hex_pub)?;
    let human = format!("{hex_pub}\n");
    Ok(SuccessOutcome {
        payload: CommandPayload::AuthPubkey(AuthPubkeyOutput { public_key }),
        human,
        ndjson_extra: Vec::new(),
    })
}

fn cmd_auth_token_sign(cwd: &Path, args: &AuthTokenSignArgs) -> Result<SuccessOutcome> {
    let maybe_ctx = WorkspaceContext::load_optional(cwd)?;
    let maybe_cfg = maybe_ctx.as_ref().map(|ctx| &ctx.config);
    let key_path = resolve_relative_to_cwd(cwd, &args.key);
    let signing_key = load_signing_key(&key_path)?;
    let repo = resolve_repo_optional(args.repo.as_deref(), maybe_cfg)?;
    let subject = match &args.subject {
        Some(raw) => ActorId::parse(raw)?,
        None => maybe_cfg
            .and_then(|cfg| cfg.actor.clone())
            .unwrap_or(ActorId::parse("agent:local")?),
    };
    let issuer = match &args.issuer {
        Some(raw) => ActorId::parse(raw)?,
        None => subject.clone(),
    };
    let subject_public_key = match &args.subject_pubkey {
        Some(hex_str) => Ed25519PublicKey::from_hex(hex_str)?,
        None => public_key_from_signing_key(&signing_key),
    };
    let token_id = match &args.token_id {
        Some(id) if !id.trim().is_empty() => id.trim().to_owned(),
        Some(_) => {
            return Err(CliError::InvalidInput(
                "`--token-id` must not be empty".to_owned(),
            ));
        }
        None => random_token_id()?,
    };
    let path_prefixes = parse_canonical_paths(&args.prefixes)?;
    let permissions = parse_permissions(&args.permissions)?;

    let now_ms = current_epoch_ms()?;
    let ttl_ms = i64::try_from(args.ttl_secs)
        .map_err(|_| CliError::InvalidInput("`--ttl-secs` exceeds i64 range".to_owned()))?
        .checked_mul(1000)
        .ok_or_else(|| CliError::InvalidInput("`--ttl-secs` overflow".to_owned()))?;
    let expires_at_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| CliError::InvalidInput("token expiration overflow".to_owned()))?;

    let payload = CapabilityTokenPayload {
        token_id,
        issuer,
        subject,
        subject_public_key,
        scope: CapabilityScope::new(repo, path_prefixes, permissions),
        issued_at_ms: now_ms,
        not_before_ms: None,
        expires_at_ms,
    };
    let signed_token = sign_capability_token(&signing_key, &payload)?;
    let token = encode_bearer_token(&signed_token)?;

    if args.save
        && let Some(ctx) = &maybe_ctx
    {
        let mut updated = ctx.config.clone();
        updated.token = Some(token.clone());
        updated.save(&ctx.config_path)?;
    }

    let human = format!("{token}\n");
    Ok(SuccessOutcome {
        payload: CommandPayload::AuthTokenSign(AuthTokenSignOutput {
            token,
            signed_token,
        }),
        human,
        ndjson_extra: Vec::new(),
    })
}

#[derive(Clone, Debug, Deserialize)]
struct PersistedWorkspaceMeta {
    workspace_id: WorkspaceId,
    base_changeset: ChangesetId,
    root_tree: TreeId,
    backend: WorkspaceBackendKind,
    root_path: PathBuf,
    #[serde(default)]
    sparse_prefixes: Vec<CanonicalPath>,
}

impl PersistedWorkspaceMeta {
    fn to_handle(&self) -> WorkspaceHandle {
        WorkspaceHandle {
            workspace_id: self.workspace_id.clone(),
            backend: self.backend,
            root_path: self.root_path.to_string_lossy().into_owned(),
            base_changeset: self.base_changeset,
        }
    }
}

struct WorkspaceContext {
    root_dir: PathBuf,
    config_path: PathBuf,
    workspaces_dir: PathBuf,
    config: WorkspaceConfig,
}

impl WorkspaceContext {
    fn load(cwd: &Path) -> Result<Self> {
        let root_dir = find_workspace_root(cwd).ok_or_else(|| {
            CliError::NotFound(format!(
                "no `.dvalin/config.json` found at or above `{}` (run `dvalin init` first)",
                cwd.display()
            ))
        })?;
        let config_path = config_file_path(&root_dir);
        let config = WorkspaceConfig::load(&config_path)?;
        let ws_dir = workspaces_dir(&root_dir);
        Ok(Self {
            root_dir,
            config_path,
            workspaces_dir: ws_dir,
            config,
        })
    }

    fn load_optional(cwd: &Path) -> Result<Option<Self>> {
        match find_workspace_root(cwd) {
            Some(root_dir) => {
                let config_path = config_file_path(&root_dir);
                let config = WorkspaceConfig::load(&config_path)?;
                let ws_dir = workspaces_dir(&root_dir);
                Ok(Some(Self {
                    root_dir,
                    config_path,
                    workspaces_dir: ws_dir,
                    config,
                }))
            }
            None => Ok(None),
        }
    }

    fn open_cas(&self) -> Result<LocalNvmeCas> {
        Ok(LocalNvmeCas::new(LocalCasConfig::new(
            &self.config.cas_dir,
        ))?)
    }

    fn open_workspace_provider(&self) -> LocalWorkspaceProvider {
        LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
            &self.config.cache_dir,
            &self.workspaces_dir,
        ))
    }

    fn state_dir(&self) -> PathBuf {
        self.workspaces_dir.join(".dvalin-state")
    }

    fn meta_path(&self, workspace_id: &WorkspaceId) -> PathBuf {
        self.state_dir().join(format!("{workspace_id}.meta.json"))
    }

    fn workspace_exists(&self, workspace_id: &WorkspaceId) -> bool {
        self.meta_path(workspace_id).is_file()
    }

    fn load_workspace_meta(&self, workspace_id: &WorkspaceId) -> Result<PersistedWorkspaceMeta> {
        let path = self.meta_path(workspace_id);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(CliError::NotFound(format!(
                    "workspace `{workspace_id}` not found"
                )));
            }
            Err(err) => return Err(CliError::io_path(&path, err)),
        };
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn list_workspaces(&self) -> Result<Vec<WorkspaceSummary>> {
        let state_dir = self.state_dir();
        if !state_dir.is_dir() {
            return Ok(Vec::new());
        }

        let mut summaries = Vec::new();
        for entry_res in
            fs::read_dir(&state_dir).map_err(|err| CliError::io_path(&state_dir, err))?
        {
            let entry = entry_res.map_err(|err| CliError::io_path(&state_dir, err))?;
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
            {
                let bytes = fs::read(&path).map_err(|err| CliError::io_path(&path, err))?;
                let meta: PersistedWorkspaceMeta = serde_json::from_slice(&bytes)?;
                let active = self.config.workspace_id.as_ref() == Some(&meta.workspace_id);
                summaries.push(WorkspaceSummary {
                    workspace_id: meta.workspace_id,
                    base_changeset: meta.base_changeset,
                    root_tree: meta.root_tree,
                    backend: meta.backend,
                    root_path: meta.root_path,
                    active,
                });
            }
        }
        summaries.sort_by(|a, b| a.workspace_id.cmp(&b.workspace_id));
        Ok(summaries)
    }
}

fn resolve_relative_to_cwd(cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

fn resolve_server_url_optional(cli: &Cli, config: Option<&WorkspaceConfig>) -> Option<String> {
    cli.server
        .clone()
        .or_else(|| std::env::var("DVALIN_SERVER").ok())
        .or_else(|| config.and_then(|cfg| cfg.server_url.clone()))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn resolve_token(cli: &Cli, config: Option<&WorkspaceConfig>) -> Option<String> {
    cli.token
        .clone()
        .or_else(|| std::env::var("DVALIN_TOKEN").ok())
        .or_else(|| config.and_then(|cfg| cfg.token.clone()))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn resolve_ca_cert(cli: &Cli, config: Option<&WorkspaceConfig>) -> Option<PathBuf> {
    cli.ca_cert
        .clone()
        .or_else(|| {
            std::env::var("DVALIN_CA_CERT")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| config.and_then(|cfg| cfg.ca_cert_path.clone()))
}

fn build_client(cli: &Cli, config: Option<&WorkspaceConfig>) -> Result<DvalinClient> {
    let base_url = resolve_server_url_optional(cli, config).ok_or_else(|| {
        CliError::Config(
            "missing server URL (pass `--server`, set `DVALIN_SERVER`, or configure `.dvalin/config.json`)"
                .to_owned(),
        )
    })?;
    let client_cfg = DvalinClientConfig::new(base_url)
        .with_token(resolve_token(cli, config))
        .with_ca_cert_path(resolve_ca_cert(cli, config));
    DvalinClient::new(client_cfg)
}

fn resolve_repo(flag: Option<&str>, config: &WorkspaceConfig) -> Result<RepoId> {
    resolve_repo_optional(flag, Some(config))
}

fn resolve_repo_optional(flag: Option<&str>, config: Option<&WorkspaceConfig>) -> Result<RepoId> {
    match flag {
        Some(raw) => Ok(RepoId::parse(raw)?),
        None => config
            .and_then(|cfg| cfg.repo.clone())
            .ok_or_else(|| CliError::InvalidInput("missing `--repo` repository id".to_owned())),
    }
}

fn resolve_actor(flag: Option<&str>, config: &WorkspaceConfig) -> Result<ActorId> {
    resolve_actor_optional(flag, Some(config))
}

fn resolve_actor_optional(flag: Option<&str>, config: Option<&WorkspaceConfig>) -> Result<ActorId> {
    match flag {
        Some(raw) => Ok(ActorId::parse(raw)?),
        None => config
            .and_then(|cfg| cfg.actor.clone())
            .ok_or_else(|| CliError::InvalidInput("missing `--actor` identity".to_owned())),
    }
}

fn resolve_workspace_id(
    flag: Option<&str>,
    cwd: &Path,
    root_dir: &Path,
    configured: Option<&WorkspaceId>,
) -> Result<WorkspaceId> {
    if let Some(raw) = flag {
        return Ok(WorkspaceId::parse(raw)?);
    }
    if let Some(inferred) = infer_workspace_id_from_cwd(cwd, root_dir) {
        return Ok(inferred);
    }
    if let Some(ws_id) = configured {
        return Ok(ws_id.clone());
    }
    Ok(WorkspaceId::parse("default")?)
}

fn resolve_workspace_id_existing(
    flag: Option<&str>,
    cwd: &Path,
    root_dir: &Path,
    configured: Option<&WorkspaceId>,
) -> Result<WorkspaceId> {
    if let Some(raw) = flag {
        return Ok(WorkspaceId::parse(raw)?);
    }
    if let Some(inferred) = infer_workspace_id_from_cwd(cwd, root_dir) {
        return Ok(inferred);
    }
    configured.cloned().ok_or_else(|| {
        CliError::NotFound(
            "no active workspace configured (run `dvalin checkout` or pass `--workspace-id`)"
                .to_owned(),
        )
    })
}

fn infer_workspace_id_from_cwd(cwd: &Path, root_dir: &Path) -> Option<WorkspaceId> {
    let ws_root = workspaces_dir(root_dir);
    let rel = cwd.strip_prefix(&ws_root).ok()?;
    let first = rel.components().next()?.as_os_str().to_str()?;
    if first == ".dvalin-state" {
        return None;
    }
    WorkspaceId::parse(first).ok()
}

fn parse_canonical_paths(raw_list: &[String]) -> Result<Vec<CanonicalPath>> {
    raw_list
        .iter()
        .map(|raw| Ok(CanonicalPath::parse(raw)?))
        .collect()
}

fn parse_permissions(raw_list: &[String]) -> Result<BTreeSet<Permission>> {
    if raw_list.is_empty() {
        return Ok(BTreeSet::from([Permission::Read, Permission::Write]));
    }
    let mut set = BTreeSet::new();
    for raw in raw_list {
        let perm = match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Permission::Read,
            "write" => Permission::Write,
            "land" => Permission::Land,
            "worker" => Permission::Worker,
            "admin" => Permission::Admin,
            other => {
                return Err(CliError::InvalidInput(format!(
                    "unknown capability permission `{other}` (expected read, write, land, worker, or admin)"
                )));
            }
        };
        set.insert(perm);
    }
    Ok(set)
}

fn current_epoch_ms() -> Result<i64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| CliError::Crypto(format!("system clock before Unix epoch: {err}")))?;
    i64::try_from(dur.as_millis())
        .map_err(|_| CliError::Crypto("system timestamp exceeds i64 range".to_owned()))
}

async fn resolve_ref_head(
    client: &DvalinClient,
    repo: &RepoId,
    target_ref: &RefName,
) -> Result<ChangesetId> {
    let refs = client.list_refs(repo).await?;
    refs.into_iter()
        .find(|record| &record.name == target_ref)
        .map(|record| record.target)
        .ok_or_else(|| {
            CliError::NotFound(format!(
                "reference `{target_ref}` not found in repository `{repo}`"
            ))
        })
}

async fn resolve_checkout_target(
    client: &DvalinClient,
    repo: &RepoId,
    ref_flag: Option<&str>,
    changeset_flag: Option<&str>,
    configured_branch: Option<&RefName>,
) -> Result<(Option<RefName>, ChangesetId)> {
    if let Some(cs_raw) = changeset_flag {
        return Ok((None, ChangesetId::from_hex(cs_raw)?));
    }
    let branch = match ref_flag {
        Some(raw) => RefName::parse(raw)?,
        None => configured_branch
            .cloned()
            .unwrap_or(RefName::parse("refs/heads/main")?),
    };
    let head = resolve_ref_head(client, repo, &branch).await?;
    Ok((Some(branch), head))
}

async fn resolve_query_changeset(
    client: &DvalinClient,
    repo: &RepoId,
    changeset_flag: Option<&str>,
    ref_flag: Option<&str>,
    config: Option<&WorkspaceConfig>,
) -> Result<ChangesetId> {
    if let Some(raw) = changeset_flag {
        return Ok(ChangesetId::from_hex(raw)?);
    }
    if let Some(raw_ref) = ref_flag {
        let target_ref = RefName::parse(raw_ref)?;
        return resolve_ref_head(client, repo, &target_ref).await;
    }
    if let Some(cs) = config.and_then(|cfg| cfg.base_changeset) {
        return Ok(cs);
    }
    Err(CliError::InvalidInput(
        "missing changeset or `--ref` for query command".to_owned(),
    ))
}

fn should_descend_sparse_dir(dir_path: &CanonicalPath, sparse_prefixes: &[CanonicalPath]) -> bool {
    if sparse_prefixes.is_empty() {
        return true;
    }
    sparse_prefixes
        .iter()
        .any(|prefix| dir_path.starts_with_prefix(prefix) || prefix.starts_with_prefix(dir_path))
}

fn should_include_sparse_leaf(
    leaf_path: &CanonicalPath,
    sparse_prefixes: &[CanonicalPath],
) -> bool {
    if sparse_prefixes.is_empty() {
        return true;
    }
    sparse_prefixes
        .iter()
        .any(|prefix| leaf_path.starts_with_prefix(prefix))
}

/// Synchronizes missing `Tree` and `Blob` CAS objects for `root_tree` from `client` into `cas`.
///
/// When `sparse_prefixes` is non-empty, prunes directory traversal and blob downloads to entries
/// matching at least one prefix, skipping unrelated subdirectories and blobs.
///
/// # Errors
///
/// Returns [`CliError::NotFound`] if the server lacks a required object, [`CliError::Core`] on
/// Merkle depth overflow or digest verification mismatch, [`CliError::Http`] / [`CliError::Api`] on
/// transport/server error, or [`CliError::Cas`] on local CAS failure.
pub async fn sync_tree_from_server(
    client: &DvalinClient,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    root_tree: TreeId,
    sparse_prefixes: &[CanonicalPath],
    events: &mut Vec<NdjsonEvent>,
) -> Result<usize> {
    let mut visited_trees: BTreeSet<(TreeId, Option<CanonicalPath>)> = BTreeSet::new();
    let mut frontier: Vec<(TreeId, Option<CanonicalPath>)> = vec![(root_tree, None)];
    let mut needed_blobs = BTreeSet::new();
    let mut downloaded = 0usize;
    let mut depth = 0usize;

    while !frontier.is_empty() {
        if depth > MAX_MERKLE_WALK_DEPTH {
            return Err(CliError::Core(DvalinError::InvalidTree(format!(
                "tree depth exceeds MAX_MERKLE_WALK_DEPTH ({MAX_MERKLE_WALK_DEPTH})"
            ))));
        }
        depth = depth.saturating_add(1);

        let frontier_objs: Vec<ObjectId> = frontier
            .iter()
            .map(|(tree_id, _)| ObjectId::Tree(*tree_id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        downloaded += fetch_missing_objects(client, cas, repo, &frontier_objs).await?;

        let mut next_frontier = Vec::new();
        for (tree_id, dir_prefix) in frontier {
            if !visited_trees.insert((tree_id, dir_prefix.clone())) {
                continue;
            }
            let tree = cas.get_tree(&tree_id).await?;
            for entry in tree.entries() {
                let child_path = match &dir_prefix {
                    None => CanonicalPath::parse(&entry.name)?,
                    Some(parent) => parent.join_segment(&entry.name)?,
                };
                match entry.kind {
                    EntryKind::Tree { id } => {
                        if should_descend_sparse_dir(&child_path, sparse_prefixes)
                            && !visited_trees.contains(&(id, Some(child_path.clone())))
                        {
                            next_frontier.push((id, Some(child_path)));
                        }
                    }
                    EntryKind::Blob { id, .. } | EntryKind::Symlink { target: id } => {
                        if should_include_sparse_leaf(&child_path, sparse_prefixes) {
                            needed_blobs.insert(ObjectId::Blob(id));
                        }
                    }
                }
            }
        }
        frontier = next_frontier;
    }

    let blob_ids: Vec<ObjectId> = needed_blobs.into_iter().collect();
    let total_blobs = u64::try_from(blob_ids.len()).unwrap_or(u64::MAX);
    let mut processed = 0u64;

    for chunk in blob_ids.chunks(CAS_SYNC_BATCH_SIZE) {
        downloaded += fetch_missing_objects(client, cas, repo, chunk).await?;
        processed = processed.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        events.push(NdjsonEvent::Progress {
            phase: "cas_sync".to_owned(),
            completed: processed,
            total: Some(total_blobs),
        });
    }

    if blob_ids.is_empty() {
        events.push(NdjsonEvent::Progress {
            phase: "cas_sync".to_owned(),
            completed: 0,
            total: Some(0),
        });
    }

    Ok(downloaded)
}

async fn fetch_missing_objects(
    client: &DvalinClient,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    candidates: &[ObjectId],
) -> Result<usize> {
    if candidates.is_empty() {
        return Ok(0);
    }

    let local_present = cas.has_many(candidates).await?;
    let mut locally_missing = Vec::new();
    for (&id, is_local) in candidates.iter().zip(local_present) {
        if !is_local {
            locally_missing.push(id);
        }
    }
    if locally_missing.is_empty() {
        return Ok(0);
    }

    let mut total_stored = 0usize;
    for chunk in locally_missing.chunks(CAS_SYNC_BATCH_SIZE) {
        let server_presence = client
            .has_many(&HasManyRequest {
                repo: repo.clone(),
                ids: chunk.to_vec(),
            })
            .await?;
        if let Some(first_missing) = server_presence.missing.first() {
            return Err(CliError::NotFound(format!(
                "remote server is missing required CAS object `{first_missing}`"
            )));
        }
        if server_presence.present.is_empty() {
            continue;
        }
        let frames = client
            .get_batch(&GetBatchRequest {
                repo: repo.clone(),
                ids: server_presence.present.clone(),
                preferred_encoding: ObjectEncoding::Zstd,
            })
            .await?;
        total_stored += decode_frames_into_cas(&frames, &server_presence.present, cas).await?;
    }
    Ok(total_stored)
}

async fn load_tree_leaves_from_cas(
    cas: &LocalNvmeCas,
    root_tree: TreeId,
    remote: Option<(&DvalinClient, &RepoId)>,
) -> Result<BTreeMap<CanonicalPath, LeafEntry>> {
    let mut leaves = BTreeMap::new();
    let mut stack: Vec<(TreeId, Option<CanonicalPath>)> = vec![(root_tree, None)];

    while let Some((tree_id, prefix)) = stack.pop() {
        let tree = match cas.get_tree(&tree_id).await {
            Ok(tree) => tree,
            Err(DvalinError::NotFound { .. }) => {
                let Some((client, repo)) = remote else {
                    return Err(CliError::Core(DvalinError::NotFound {
                        entity: "tree".to_owned(),
                        key: tree_id.to_hex(),
                    }));
                };
                fetch_missing_objects(client, cas, repo, &[ObjectId::Tree(tree_id)]).await?;
                cas.get_tree(&tree_id).await?
            }
            Err(err) => return Err(err.into()),
        };
        for entry in tree.entries() {
            let child_path = match &prefix {
                None => CanonicalPath::parse(&entry.name)?,
                Some(parent) => parent.join_segment(&entry.name)?,
            };
            match entry.kind {
                EntryKind::Tree { id } => stack.push((id, Some(child_path))),
                EntryKind::Blob { id, size } => {
                    leaves.insert(
                        child_path.clone(),
                        LeafEntry::new(child_path, entry.mode, LeafKind::Blob { id, size })?,
                    );
                }
                EntryKind::Symlink { target } => {
                    leaves.insert(
                        child_path.clone(),
                        LeafEntry::new(
                            child_path,
                            FileMode::Symlink,
                            LeafKind::Symlink { target },
                        )?,
                    );
                }
            }
        }
    }

    Ok(leaves)
}

async fn apply_dirty_entries_to_leaves(
    cas: &LocalNvmeCas,
    ws_root: &Path,
    dirty: &[DirtyEntry],
    leaves: &mut BTreeMap<CanonicalPath, LeafEntry>,
    candidate_sizes: &mut BTreeMap<ObjectId, u64>,
) -> Result<()> {
    // Apply deletions first so file<->directory replacements never collide in `leaves`.
    for entry in dirty {
        if entry.kind == DirtyEntryKind::Deleted {
            leaves.remove(&entry.path);
        }
    }

    for entry in dirty {
        if matches!(entry.kind, DirtyEntryKind::Added | DirtyEntryKind::Modified) {
            let abs_path = ws_root.join(entry.path.as_str());
            let meta =
                fs::symlink_metadata(&abs_path).map_err(|err| CliError::io_path(&abs_path, err))?;

            if meta.file_type().is_symlink() {
                let target_path =
                    fs::read_link(&abs_path).map_err(|err| CliError::io_path(&abs_path, err))?;
                let target_str = target_path.to_str().ok_or_else(|| {
                    CliError::InvalidInput(format!(
                        "symlink `{}` target is not valid UTF-8",
                        entry.path
                    ))
                })?;
                validate_symlink_target(&entry.path, target_str)?;
                let raw = target_str.as_bytes();
                let target_blob = cas.put_blob(raw).await?;
                let size = u64::try_from(raw.len()).unwrap_or(u64::MAX);
                candidate_sizes.insert(ObjectId::Blob(target_blob), size);
                leaves.insert(
                    entry.path.clone(),
                    LeafEntry::new(
                        entry.path.clone(),
                        FileMode::Symlink,
                        LeafKind::Symlink {
                            target: target_blob,
                        },
                    )?,
                );
            } else {
                let bytes = fs::read(&abs_path).map_err(|err| CliError::io_path(&abs_path, err))?;
                let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                let blob_id = cas.put_blob(&bytes).await?;
                let mode = detect_file_mode(&meta);
                candidate_sizes.insert(ObjectId::Blob(blob_id), size);
                leaves.insert(
                    entry.path.clone(),
                    LeafEntry::new(
                        entry.path.clone(),
                        mode,
                        LeafKind::Blob { id: blob_id, size },
                    )?,
                );
            }
        }
    }

    Ok(())
}

fn detect_file_mode(meta: &fs::Metadata) -> FileMode {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 != 0 {
            FileMode::Executable
        } else {
            FileMode::Regular
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        FileMode::Regular
    }
}

async fn upload_missing_objects(
    client: &DvalinClient,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    candidate_sizes: &BTreeMap<ObjectId, u64>,
    events: &mut Vec<NdjsonEvent>,
) -> Result<usize> {
    if candidate_sizes.is_empty() {
        return Ok(0);
    }

    let all_ids: Vec<ObjectId> = candidate_sizes.keys().copied().collect();
    let mut to_upload = Vec::new();
    for chunk in all_ids.chunks(CAS_SYNC_BATCH_SIZE) {
        let resp = client
            .has_many(&HasManyRequest {
                repo: repo.clone(),
                ids: chunk.to_vec(),
            })
            .await?;
        to_upload.extend(resp.missing);
    }

    let total = u64::try_from(to_upload.len()).unwrap_or(u64::MAX);
    let mut uploaded = 0usize;

    for chunk in chunk_upload_ids_by_budget(&to_upload, candidate_sizes) {
        let frames =
            encode_objects_as_frames(cas, &chunk, candidate_sizes, ObjectEncoding::Raw).await?;
        let put_resp = client.put_batch(&frames).await?;
        uploaded += put_resp.stored.len() + put_resp.deduplicated.len();
        events.push(NdjsonEvent::Progress {
            phase: "cas_upload".to_owned(),
            completed: u64::try_from(uploaded).unwrap_or(u64::MAX),
            total: Some(total),
        });
    }

    Ok(uploaded)
}

fn chunk_upload_ids_by_budget(
    ids: &[ObjectId],
    candidate_sizes: &BTreeMap<ObjectId, u64>,
) -> Vec<Vec<ObjectId>> {
    let max_bytes = u64::try_from(MAX_PUT_BATCH_BYTES).unwrap_or(u64::MAX);
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0u64;

    for &id in ids {
        let size = candidate_sizes.get(&id).copied().unwrap_or(0);
        if !current.is_empty()
            && (current.len() >= CAS_SYNC_BATCH_SIZE
                || current_bytes.saturating_add(size) > max_bytes)
        {
            batches.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current.push(id);
        current_bytes = current_bytes.saturating_add(size);
    }

    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

/// Helper constructor for [`PathConflict`] formatting tests and diagnostics.
#[must_use]
pub fn format_conflicts_summary(conflicts: &[PathConflict]) -> String {
    let mut out = String::new();
    crate::output::append_human_conflicts(&mut out, conflicts);
    out
}

/// Re-export [`StoredChangeset`] helper for callers inspecting commit history payloads.
pub type HistoryRecord = StoredChangeset;

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn workspace_backup_and_restore_preserves_files_and_state() -> TestResult {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let cas_dir = dvalin_dir(root).join("cas");
        let cache_dir = dvalin_dir(root).join("cache");
        let ws_dir = workspaces_dir(root);
        let state_dir = ws_dir.join(".dvalin-state");
        fs::create_dir_all(&state_dir)?;

        let ws_id = WorkspaceId::parse("ws-rollback")?;
        let old_root = ws_dir.join(ws_id.as_str());
        fs::create_dir_all(old_root.join("src"))?;
        fs::write(old_root.join("src/lib.rs"), b"original-content")?;

        let idx_path = state_dir.join(format!("{ws_id}.idx"));
        let meta_path = state_dir.join(format!("{ws_id}.meta.json"));
        fs::write(&idx_path, b"idx-v1")?;
        fs::write(&meta_path, b"meta-v1")?;

        let cfg = WorkspaceConfig::new(cas_dir, cache_dir);
        let cfg_path = config_file_path(root);
        cfg.save(&cfg_path)?;
        let ctx = WorkspaceContext {
            root_dir: root.to_path_buf(),
            config_path: cfg_path,
            workspaces_dir: ws_dir,
            config: cfg,
        };

        let mut backup = backup_existing_workspace(&ctx, &ws_id, &old_root, 1234, 7)?;
        assert!(!old_root.exists());
        assert!(!idx_path.exists());
        assert!(!meta_path.exists());

        // Simulate partial failed materialization in target dir before rollback.
        fs::create_dir_all(&old_root)?;
        fs::write(old_root.join("partial.tmp"), b"corrupt")?;

        restore_backed_up_workspace(&mut backup);
        assert_eq!(
            fs::read_to_string(old_root.join("src/lib.rs"))?,
            "original-content"
        );
        assert!(!old_root.join("partial.tmp").exists());
        assert_eq!(fs::read_to_string(&idx_path)?, "idx-v1");
        assert_eq!(fs::read_to_string(&meta_path)?, "meta-v1");
        Ok(())
    }
}
