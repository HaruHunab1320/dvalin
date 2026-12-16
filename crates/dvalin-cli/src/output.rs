//! Deterministic `--json`, `--ndjson`, and human-readable CLI output formatters.

use std::fmt::Write as _;

use dvalin_core::{DeltaKind, DirtyEntryKind, EntryKind};
use dvalin_proto::v1::{
    AffectedPathsResponse, ApiError, BlamePathResponse, CliExitCode, CliJsonEnvelope,
    CommitResponse, DiffChangesetsResponse, ListTreeResponse, LogHistoryResponse, NdjsonEvent,
    PathConflict, PathConflictKind, ReadFileResponse,
};
use serde::Serialize;

use crate::error::{CliError, Result};

/// Output formatting mode selected by `--json` or `--ndjson` global flags.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum OutputMode {
    /// Human-friendly line-oriented text output.
    #[default]
    Human,
    /// Single deterministic [`CliJsonEnvelope`] `JSON` document.
    Json,
    /// Streaming newline-delimited [`NdjsonEvent`] `JSON` lines.
    Ndjson,
}

impl OutputMode {
    /// Resolves the [`OutputMode`] from global `--json` and `--ndjson` flags.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::InvalidInput`] if both `--json` and `--ndjson` are set simultaneously.
    pub fn from_flags(json: bool, ndjson: bool) -> Result<Self> {
        match (json, ndjson) {
            (true, true) => Err(CliError::InvalidInput(
                "cannot combine `--json` and `--ndjson` output modes".to_owned(),
            )),
            (true, false) => Ok(Self::Json),
            (false, true) => Ok(Self::Ndjson),
            (false, false) => Ok(Self::Human),
        }
    }
}

/// Converts a [`CliExitCode`] to a process exit status byte (`u8`).
#[must_use]
pub const fn exit_code_to_u8(code: CliExitCode) -> u8 {
    match code {
        CliExitCode::Success => 0,
        CliExitCode::InvalidInput => 2,
        CliExitCode::Conflict => 3,
        CliExitCode::AuthDenied => 4,
        CliExitCode::NotFound => 5,
        CliExitCode::RuntimeFailure => 6,
    }
}

/// Formats a successful [`CliJsonEnvelope`] as deterministic single-line `JSON`.
///
/// # Errors
///
/// Returns [`CliError::Json`] if serialization fails.
pub fn format_json_ok<T: Serialize>(command: &str, data: T) -> Result<String> {
    let envelope = CliJsonEnvelope::ok(command, data);
    Ok(serde_json::to_string(&envelope)?)
}

/// Formats an error [`CliJsonEnvelope`] as deterministic single-line `JSON`.
///
/// # Errors
///
/// Returns [`CliError::Json`] if serialization fails.
pub fn format_json_err(command: &str, error: ApiError) -> Result<String> {
    let envelope: CliJsonEnvelope<serde_json::Value> = CliJsonEnvelope::err(command, error);
    Ok(serde_json::to_string(&envelope)?)
}

/// Formats a stream of [`NdjsonEvent`] items as newline-delimited `JSON` lines.
///
/// # Errors
///
/// Returns [`CliError::Json`] if any event fails to serialize.
pub fn format_ndjson_events(events: &[NdjsonEvent]) -> Result<String> {
    let mut out = String::new();
    for event in events {
        let line = serde_json::to_string(event)?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Formats an error according to the selected [`OutputMode`], returning `(stdout, stderr)`.
///
/// In `Json` and `Ndjson` modes, structured error payloads are written to `stdout` so machine
/// callers always receive valid `JSON` / `NDJSON` even on non-zero exit codes.
///
/// # Errors
///
/// Returns [`CliError::Json`] if `JSON` serialization fails.
pub fn format_error_output(
    mode: OutputMode,
    command: &str,
    err: &CliError,
) -> Result<(String, String)> {
    match mode {
        OutputMode::Human => Ok((String::new(), format_human_error(err))),
        OutputMode::Json => {
            let mut line = format_json_err(command, err.to_api_error())?;
            line.push('\n');
            Ok((line, String::new()))
        }
        OutputMode::Ndjson => {
            let mut events = Vec::new();
            if let CliError::LandConflict {
                target_ref,
                current_head,
                conflicts,
            } = err
            {
                events.push(NdjsonEvent::Diagnostic {
                    level: "warn".to_owned(),
                    message: format!(
                        "land onto `{target_ref}` conflicted at head {current_head} ({} path(s))",
                        conflicts.len()
                    ),
                });
            }
            events.push(NdjsonEvent::Finished {
                exit_code: err.exit_code(),
                error: Some(err.to_api_error()),
            });
            Ok((format_ndjson_events(&events)?, String::new()))
        }
    }
}

/// Formats a [`CliError`] cleanly for human terminal output, including conflict hunks.
#[must_use]
pub fn format_human_error(err: &CliError) -> String {
    match err {
        CliError::LandConflict {
            target_ref,
            current_head,
            conflicts,
        } => {
            let mut out = format!(
                "error: conflict landing onto `{target_ref}` (current head {current_head})\n"
            );
            append_human_conflicts(&mut out, conflicts);
            out
        }
        other => format!("error: {other}\n"),
    }
}

/// Appends structured [`PathConflict`] summaries and diff3 conflict hunks to a human buffer.
pub fn append_human_conflicts(out: &mut String, conflicts: &[PathConflict]) {
    for conflict in conflicts {
        let kind_label = match conflict.kind {
            PathConflictKind::TextContent => "text_content",
            PathConflictKind::BinaryContent => "binary_content",
            PathConflictKind::AddAdd => "add_add",
            PathConflictKind::ModifyDelete => "modify_delete",
            PathConflictKind::FileDirectory => "file_directory",
        };
        let _ = writeln!(out, "  CONFLICT ({kind_label}): {}", conflict.path);
        for hunk in &conflict.hunks {
            let start = hunk
                .base_start_line
                .map_or_else(|| "new".to_owned(), |line| line.to_string());
            let _ = writeln!(out, "    @@ base line {start} @@");
            for line in &hunk.ours_lines {
                let _ = writeln!(out, "    +ours:   {line}");
            }
            for line in &hunk.theirs_lines {
                let _ = writeln!(out, "    +theirs: {line}");
            }
        }
    }
}

/// Formats a [`DirtyEntryKind`] marker for human status output.
#[must_use]
pub const fn dirty_kind_code(kind: DirtyEntryKind) -> &'static str {
    match kind {
        DirtyEntryKind::Added => "A",
        DirtyEntryKind::Modified => "M",
        DirtyEntryKind::Deleted => "D",
    }
}

/// Formats a [`DeltaKind`] marker for human diff output.
#[must_use]
pub const fn delta_kind_code(kind: DeltaKind) -> &'static str {
    match kind {
        DeltaKind::Added => "A",
        DeltaKind::Modified => "M",
        DeltaKind::Deleted => "D",
    }
}

/// Formats [`CommitResponse`] for human terminal output.
#[must_use]
pub fn format_human_commit(resp: &CommitResponse) -> String {
    let mut out = format!(
        "committed {} (seq {}, tree {})\n",
        resp.changeset.id, resp.seq, resp.changeset.tree
    );
    if let Some(version) = resp.ref_version {
        let _ = writeln!(out, "ref_version: {version}");
    }
    out
}

/// Formats [`ReadFileResponse`] for human terminal output.
#[must_use]
pub fn format_human_read_file(resp: &ReadFileResponse) -> String {
    let mut out = String::new();
    match std::str::from_utf8(&resp.data) {
        Ok(text) => {
            out.push_str(text);
            if !text.ends_with('\n') && !text.is_empty() {
                out.push('\n');
            }
        }
        Err(_) => {
            let _ = writeln!(
                out,
                "<binary {} bytes, blob {}>",
                resp.data.len(),
                resp.blob_id
            );
        }
    }
    out
}

/// Formats [`ListTreeResponse`] for human terminal output.
#[must_use]
pub fn format_human_list_tree(resp: &ListTreeResponse) -> String {
    let mut out = format!("tree {}\n", resp.tree_id);
    for item in &resp.entries {
        let kind_tag = match item.kind {
            EntryKind::Blob { size, .. } => format!("blob ({size} B)"),
            EntryKind::Tree { id } => format!("tree ({id})"),
            EntryKind::Symlink { target } => format!("symlink ({target})"),
        };
        let _ = writeln!(out, "  {:10?} {}  {}", item.mode, item.path, kind_tag);
    }
    out
}

/// Formats [`DiffChangesetsResponse`] for human terminal output.
#[must_use]
pub fn format_human_remote_diff(resp: &DiffChangesetsResponse) -> String {
    let mut out = format!("diff {} -> {}\n", resp.base_tree, resp.target_tree);
    if resp.deltas.is_empty() {
        out.push_str("  (no changes)\n");
    } else {
        for delta in &resp.deltas {
            let _ = writeln!(out, "  {} {}", delta_kind_code(delta.kind), delta.path);
        }
    }
    out
}

/// Formats [`LogHistoryResponse`] for human terminal output.
#[must_use]
pub fn format_human_history(resp: &LogHistoryResponse) -> String {
    let mut out = String::new();
    for stored in &resp.changesets {
        let _ = writeln!(
            out,
            "{} (seq {}) {} - {}",
            stored.changeset.id, stored.seq, stored.changeset.author, stored.changeset.message
        );
    }
    out
}

/// Formats [`BlamePathResponse`] for human terminal output.
#[must_use]
pub fn format_human_blame(resp: &BlamePathResponse) -> String {
    let mut out = String::new();
    for entry in &resp.entries {
        let _ = writeln!(
            out,
            "{} {} (seq {}) {} - {}",
            delta_kind_code(entry.kind),
            entry.changeset_id,
            entry.seq,
            entry.author,
            entry.message
        );
    }
    out
}

/// Formats [`AffectedPathsResponse`] for human terminal output.
#[must_use]
pub fn format_human_affected(resp: &AffectedPathsResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "deltas ({}):", resp.deltas.len());
    for delta in &resp.deltas {
        let _ = writeln!(out, "  {} {}", delta_kind_code(delta.kind), delta.path);
    }
    let _ = writeln!(out, "subtrees ({}):", resp.subtrees.len());
    for subtree in &resp.subtrees {
        let dir = subtree
            .directory
            .as_ref()
            .map_or_else(|| "<root>".to_owned(), ToString::to_string);
        let old_hex = subtree
            .old_tree
            .map_or_else(|| "-".to_owned(), |id| id.to_hex());
        let new_hex = subtree
            .new_tree
            .map_or_else(|| "-".to_owned(), |id| id.to_hex());
        let _ = writeln!(out, "  {dir}: {old_hex} -> {new_hex}");
    }
    out
}

#[cfg(test)]
mod tests {
    use dvalin_core::{CanonicalPath, ChangesetId, RefName};
    use dvalin_proto::v1::{MergeConflictHunk, PathConflict, PathConflictKind};

    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn output_mode_flags_and_formatters() -> TestResult {
        assert_eq!(OutputMode::from_flags(false, false)?, OutputMode::Human);
        assert_eq!(OutputMode::from_flags(true, false)?, OutputMode::Json);
        assert_eq!(OutputMode::from_flags(false, true)?, OutputMode::Ndjson);
        assert!(OutputMode::from_flags(true, true).is_err());

        let err = CliError::LandConflict {
            target_ref: RefName::parse("refs/heads/main")?,
            current_head: ChangesetId::hash_canonical(b"head"),
            conflicts: vec![PathConflict {
                path: CanonicalPath::parse("src/main.rs")?,
                kind: PathConflictKind::TextContent,
                hunks: vec![MergeConflictHunk {
                    base_start_line: Some(1),
                    base_lines: vec!["old".to_owned()],
                    ours_lines: vec!["ours".to_owned()],
                    theirs_lines: vec!["theirs".to_owned()],
                }],
            }],
        };

        let (json_stdout, json_stderr) = format_error_output(OutputMode::Json, "land", &err)?;
        assert_eq!(json_stderr, "");
        let env: CliJsonEnvelope<serde_json::Value> = serde_json::from_str(json_stdout.trim())?;
        assert!(!env.ok);
        assert_eq!(env.command, "land");

        let (nd_stdout, nd_stderr) = format_error_output(OutputMode::Ndjson, "land", &err)?;
        assert_eq!(nd_stderr, "");
        let lines: Vec<NdjsonEvent> = nd_stdout
            .lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(lines.len(), 2);
        assert!(matches!(
            lines[1],
            NdjsonEvent::Finished {
                exit_code: CliExitCode::Conflict,
                ..
            }
        ));
        Ok(())
    }
}
