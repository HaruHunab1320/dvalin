//! Command-line client library for Dvalin (`dvalin`).
//!
//! Provides:
//! - [`CliError`] mapping cleanly to [`dvalin_proto::v1::CliExitCode`] and
//!   [`dvalin_proto::v1::ApiError`].
//! - [`DvalinClient`] (`HTTP/2` + pure-Rust `rustls`) covering all `/v1/...` routes.
//! - [`generate_keypair_file`], [`load_signing_key`], capability token signing, and
//!   [`WorkspaceConfig`] persistence (`.dvalin/config.json`).
//! - [`OutputMode`] deterministic formatters (`Human`, `--json`, `--ndjson`).
//! - [`CliApp`] and [`run_command`] for both `main.rs` and `dvalin-sim` in-process execution.

pub mod client;
pub mod commands;
pub mod error;
pub mod keys;
pub mod output;

pub use client::{
    DvalinClient, DvalinClientConfig, MAX_PUT_BATCH_BYTES, MAX_PUT_BATCH_FRAMES,
    decode_frames_into_cas, encode_objects_as_frames,
};
pub use commands::{
    AuthCommand, AuthKeygenArgs, AuthKeygenOutput, AuthPubkeyArgs, AuthPubkeyOutput,
    AuthTokenSignArgs, AuthTokenSignOutput, CheckoutArgs, CheckoutOutput, Cli, CliApp, Command,
    CommandExecution, CommandPayload, CommitArgs, CommitOutput, DiffArgs, DiffOutput, InitArgs,
    InitOutput, LandArgs, LandOutput, LocalDiffOutput, QueryAffectedArgs, QueryBlameArgs,
    QueryCommand, QueryDiffArgs, QueryHistoryArgs, QueryReadArgs, QueryTreeArgs, StatusArgs,
    SyncArgs, SyncOutput, WorkspaceCommand, WorkspaceCreateArgs, WorkspaceListOutput,
    WorkspacePruneArgs, WorkspacePruneOutput, WorkspaceSummary, format_conflicts_summary,
    run_command, sync_tree_from_server,
};
pub use error::{
    CliError, ConflictDetail, Result, api_error_code_to_exit_code, http_status_to_api_error_code,
};
pub use keys::{
    CONFIG_FILE_NAME, DVALIN_DIR_NAME, WorkspaceConfig, config_file_path, decode_bearer_token,
    dvalin_dir, encode_bearer_token, find_workspace_root, generate_keypair_file,
    load_public_key_hex, load_signing_key, public_key_from_signing_key, public_key_hex,
    random_token_id, sign_capability_token, verify_capability_token, workspaces_dir,
};
pub use output::{
    OutputMode, append_human_conflicts, delta_kind_code, dirty_kind_code, exit_code_to_u8,
    format_error_output, format_human_affected, format_human_blame, format_human_commit,
    format_human_error, format_human_history, format_human_list_tree, format_human_read_file,
    format_human_remote_diff, format_json_err, format_json_ok, format_ndjson_events,
};

/// Returns the canonical CLI binary identifier.
#[must_use]
pub const fn cli_name() -> &'static str {
    "dvalin"
}
