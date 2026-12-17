//! Round-trip JSON serialization tests for all frozen `dvalin-proto::v1` wire and CLI schemas.

use std::collections::{BTreeMap, BTreeSet};

use dvalin_core::{
    ActorId, BlameEntry, BlobId, CanonicalPath, CapabilityScope, Changeset, ChangesetBody,
    ChangesetId, DeltaKind, EntryKind, FileMode, ObjectId, PathDelta, Permission, RefName, RepoId,
    StoredChangeset, TreeId, WalSeq, WorkspaceId,
};
use dvalin_proto::v1::{
    AffectedPathsRequest, AffectedPathsResponse, AffectedSubtree, ApiError, ApiErrorCode,
    BlamePathRequest, BlamePathResponse, CapabilityTokenPayload, CasStreamFrame, CliExitCode,
    CliJsonEnvelope, CommitRequest, CommitResponse, DiffChangesetsRequest, DiffChangesetsResponse,
    Ed25519PublicKey, Ed25519Signature, GetBatchRequest, HasManyRequest, HasManyResponse,
    LandRequest, LandResponse, ListTreeRequest, ListTreeResponse, LogHistoryRequest,
    LogHistoryResponse, MergeConflictHunk, MergeRequest, MergeResponse, NdjsonEvent,
    ObjectEncoding, PathConflict, PathConflictKind, PutBatchResponse, ReadFileRequest,
    ReadFileResponse, RebaseRequest, SignedCapabilityToken, TreeListingItem,
};
use dvalin_proto::{PROTOCOL_VERSION, WireVersion};
use serde::{Serialize, de::DeserializeOwned};

type BoxError = Box<dyn std::error::Error>;

fn assert_json_round_trip<T>(value: &T) -> Result<serde_json::Value, BoxError>
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let json_text = serde_json::to_string(value)?;
    let decoded: T = serde_json::from_str(&json_text)?;
    assert_eq!(&decoded, value);
    let as_value: serde_json::Value = serde_json::from_str(&json_text)?;
    Ok(as_value)
}

fn sample_changeset() -> Result<Changeset, BoxError> {
    let mut metadata = BTreeMap::new();
    metadata.insert("lane".to_owned(), "m0-3".to_owned());

    Ok(Changeset::from_body(ChangesetBody {
        repo: RepoId::parse("dvalin")?,
        parents: vec![ChangesetId::hash_canonical(b"parent-0")],
        tree: TreeId::hash_canonical(b"tree-0"),
        author: ActorId::parse("agent:reviewer")?,
        timestamp_ms: 1_700_000_000_123,
        message: "freeze v1 protocol".to_owned(),
        deltas: vec![PathDelta {
            path: CanonicalPath::parse("crates/dvalin-proto/src/lib.rs")?,
            kind: DeltaKind::Modified,
        }],
        metadata,
    })?)
}

#[test]
fn auth_and_version_round_trip() -> Result<(), BoxError> {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_json_round_trip(&WireVersion::V1)?;

    let pub_key = Ed25519PublicKey::from_bytes([0x11; 32]);
    let sig = Ed25519Signature::from_bytes([0x22; 64]);
    let scope = CapabilityScope::new(
        RepoId::parse("dvalin")?,
        vec![CanonicalPath::parse("crates/dvalin-cas")?],
        BTreeSet::from([
            Permission::Read,
            Permission::Write,
            Permission::Land,
            Permission::Worker,
            Permission::Admin,
        ]),
    );

    let token = SignedCapabilityToken {
        version: PROTOCOL_VERSION,
        payload: CapabilityTokenPayload {
            token_id: "tok_01".to_owned(),
            issuer: ActorId::parse("authority:local")?,
            subject: ActorId::parse("agent:cas-worker")?,
            subject_public_key: pub_key,
            scope,
            issued_at_ms: 1_700_000_000_000,
            not_before_ms: None,
            expires_at_ms: 1_700_003_600_000,
        },
        signature: sig,
    };

    let val = assert_json_round_trip(&token)?;
    assert_eq!(val["version"], 1);
    assert_eq!(val["payload"]["subject_public_key"], pub_key.to_hex());
    assert_eq!(val["signature"], sig.to_hex());

    assert!(Ed25519PublicKey::from_hex("bad").is_err());
    assert!(Ed25519Signature::from_hex("bad").is_err());
    Ok(())
}

#[test]
fn cas_streaming_messages_round_trip() -> Result<(), BoxError> {
    let repo = RepoId::parse("dvalin")?;
    let blob_obj = ObjectId::Blob(BlobId::hash_bytes(b"blob-data"));
    let tree_obj = ObjectId::Tree(TreeId::hash_canonical(b"tree-data"));

    assert_json_round_trip(&HasManyRequest {
        repo: repo.clone(),
        ids: vec![blob_obj, tree_obj],
    })?;
    assert_json_round_trip(&HasManyResponse {
        present: vec![blob_obj],
        missing: vec![tree_obj],
    })?;
    assert_json_round_trip(&GetBatchRequest {
        repo,
        ids: vec![blob_obj, tree_obj],
        preferred_encoding: ObjectEncoding::Zstd,
    })?;
    assert_json_round_trip(&PutBatchResponse {
        stored: vec![tree_obj],
        deduplicated: vec![blob_obj],
        bytes_received: 512,
    })?;

    let frames = vec![
        CasStreamFrame::Header {
            id: blob_obj,
            uncompressed_size: 9,
            encoding: ObjectEncoding::Raw,
        },
        CasStreamFrame::Chunk {
            id: blob_obj,
            chunk_index: 0,
            data: b"blob-data".to_vec(),
        },
        CasStreamFrame::EndOfObject { id: blob_obj },
        CasStreamFrame::Done { object_count: 1 },
    ];
    for frame in &frames {
        let json = assert_json_round_trip(frame)?;
        assert!(json["frame"].is_string());
    }
    Ok(())
}

#[test]
fn vcs_rpc_messages_round_trip() -> Result<(), BoxError> {
    let repo = RepoId::parse("dvalin")?;
    let author = ActorId::parse("agent:merge-bot")?;
    let branch = RefName::parse("refs/heads/main")?;
    let cs = sample_changeset()?;
    let base_id = ChangesetId::hash_canonical(b"base");
    let ours_id = ChangesetId::hash_canonical(b"ours");
    let theirs_id = ChangesetId::hash_canonical(b"theirs");

    assert_json_round_trip(&CommitRequest {
        repo: repo.clone(),
        parents: cs.parents.clone(),
        tree: cs.tree,
        author: author.clone(),
        message: cs.message.clone(),
        deltas: cs.deltas.clone(),
        update_ref: Some(branch.clone()),
        expected_ref_target: Some(base_id),
    })?;
    assert_json_round_trip(&CommitResponse {
        changeset: cs.clone(),
        seq: WalSeq(42),
        ref_version: Some(7),
    })?;

    assert_json_round_trip(&MergeRequest {
        repo: repo.clone(),
        base: Some(base_id),
        ours: ours_id,
        theirs: theirs_id,
        author: author.clone(),
        message: "merge feature".to_owned(),
        target_ref: Some(branch.clone()),
    })?;

    let conflict_kinds = [
        PathConflictKind::TextContent,
        PathConflictKind::BinaryContent,
        PathConflictKind::AddAdd,
        PathConflictKind::ModifyDelete,
        PathConflictKind::FileDirectory,
    ];
    let conflicts: Vec<PathConflict> = conflict_kinds
        .iter()
        .enumerate()
        .map(|(idx, &kind)| {
            let path = CanonicalPath::parse(&format!("src/conflict_{idx}.rs"))?;
            Ok(PathConflict {
                path,
                kind,
                hunks: if kind == PathConflictKind::TextContent {
                    vec![MergeConflictHunk {
                        base_start_line: Some(10),
                        base_lines: vec!["let x = 1;".to_owned()],
                        ours_lines: vec!["let x = 2;".to_owned()],
                        theirs_lines: vec!["let x = 3;".to_owned()],
                    }]
                } else {
                    Vec::new()
                },
            })
        })
        .collect::<Result<Vec<_>, dvalin_core::DvalinError>>()?;

    assert_json_round_trip(&MergeResponse::Clean {
        changeset: cs.clone(),
        seq: WalSeq(43),
        merged_tree: cs.tree,
    })?;
    assert_json_round_trip(&MergeResponse::Conflicts {
        base: base_id,
        conflicts: conflicts.clone(),
    })?;

    assert_json_round_trip(&RebaseRequest {
        repo: repo.clone(),
        source: theirs_id,
        onto: ours_id,
        author: author.clone(),
    })?;
    assert_json_round_trip(&LandRequest {
        repo,
        changeset: cs.id,
        target_ref: branch,
        author,
        expected_head: Some(ours_id),
    })?;
    assert_json_round_trip(&LandResponse::Landed {
        head: cs.id,
        ref_version: 8,
        seq: WalSeq(44),
    })?;
    assert_json_round_trip(&LandResponse::Conflicts {
        current_head: ours_id,
        conflicts,
    })?;
    Ok(())
}

#[test]
fn query_messages_round_trip() -> Result<(), BoxError> {
    let repo = RepoId::parse("dvalin")?;
    let cs = sample_changeset()?;
    let path = CanonicalPath::parse("crates/dvalin-core/src/lib.rs")?;
    let blob_id = BlobId::hash_bytes(b"pub fn hello() {}");
    let tree_id = TreeId::hash_canonical(b"root");

    assert_json_round_trip(&ReadFileRequest {
        repo: repo.clone(),
        changeset: cs.id,
        path: path.clone(),
        offset: Some(0),
        limit_bytes: Some(4096),
    })?;
    assert_json_round_trip(&ReadFileResponse {
        path: path.clone(),
        blob_id,
        mode: FileMode::Regular,
        total_size: 17,
        data: b"pub fn hello() {}".to_vec(),
        truncated: false,
    })?;

    assert_json_round_trip(&ListTreeRequest {
        repo: repo.clone(),
        changeset: cs.id,
        directory: Some(CanonicalPath::parse("crates")?),
        recursive: true,
    })?;
    assert_json_round_trip(&ListTreeResponse {
        tree_id,
        entries: vec![TreeListingItem {
            path: path.clone(),
            mode: FileMode::Regular,
            kind: EntryKind::Blob {
                id: blob_id,
                size: 17,
            },
        }],
    })?;

    assert_json_round_trip(&DiffChangesetsRequest {
        repo: repo.clone(),
        base: cs.parents[0],
        target: cs.id,
        path_prefix: Some(CanonicalPath::parse("crates")?),
    })?;
    assert_json_round_trip(&DiffChangesetsResponse {
        base_tree: TreeId::hash_canonical(b"old"),
        target_tree: tree_id,
        deltas: cs.deltas.clone(),
    })?;

    assert_json_round_trip(&LogHistoryRequest {
        repo: repo.clone(),
        head: cs.id,
        limit: 50,
    })?;
    assert_json_round_trip(&LogHistoryResponse {
        changesets: vec![StoredChangeset {
            seq: WalSeq(1),
            changeset: cs.clone(),
        }],
    })?;

    assert_json_round_trip(&BlamePathRequest {
        repo: repo.clone(),
        head: cs.id,
        path: path.clone(),
        limit: 10,
    })?;
    assert_json_round_trip(&BlamePathResponse {
        entries: vec![BlameEntry {
            seq: WalSeq(1),
            changeset_id: cs.id,
            author: cs.author.clone(),
            timestamp_ms: cs.timestamp_ms,
            kind: DeltaKind::Added,
            message: cs.message,
        }],
    })?;

    assert_json_round_trip(&AffectedPathsRequest {
        repo,
        base: Some(cs.parents[0]),
        candidate: cs.id,
    })?;
    assert_json_round_trip(&AffectedPathsResponse {
        deltas: vec![PathDelta {
            path,
            kind: DeltaKind::Modified,
        }],
        subtrees: vec![AffectedSubtree {
            directory: None,
            old_tree: Some(TreeId::hash_canonical(b"old-root")),
            new_tree: Some(tree_id),
        }],
    })?;
    Ok(())
}

#[test]
fn cli_and_api_error_schemas_round_trip() -> Result<(), BoxError> {
    let error_codes = [
        ApiErrorCode::InvalidRequest,
        ApiErrorCode::Unauthenticated,
        ApiErrorCode::PermissionDenied,
        ApiErrorCode::NotFound,
        ApiErrorCode::Conflict,
        ApiErrorCode::HashMismatch,
        ApiErrorCode::Internal,
    ];
    for code in error_codes {
        assert_json_round_trip(&ApiError {
            code,
            message: "sample error".to_owned(),
            detail: Some("{\"field\":\"path\"}".to_owned()),
            retryable: code == ApiErrorCode::Conflict,
        })?;
    }

    let exit_codes = [
        (CliExitCode::Success, 0),
        (CliExitCode::InvalidInput, 2),
        (CliExitCode::Conflict, 3),
        (CliExitCode::AuthDenied, 4),
        (CliExitCode::NotFound, 5),
        (CliExitCode::RuntimeFailure, 6),
    ];
    for (exit_code, numeric) in exit_codes {
        assert_eq!(exit_code.code(), numeric);
        assert_json_round_trip(&exit_code)?;
    }

    let ok_env = CliJsonEnvelope::ok("status", vec!["clean".to_owned()]);
    let err_env: CliJsonEnvelope<Vec<String>> = CliJsonEnvelope::err(
        "land",
        ApiError {
            code: ApiErrorCode::Conflict,
            message: "merge conflict".to_owned(),
            detail: None,
            retryable: false,
        },
    );
    assert_json_round_trip(&ok_env)?;
    assert_json_round_trip(&err_env)?;

    let events = vec![
        NdjsonEvent::Progress {
            phase: "cas_sync".to_owned(),
            completed: 10,
            total: Some(25),
        },
        NdjsonEvent::WorkspaceMaterialized {
            workspace_id: WorkspaceId::parse("ws-agent-01")?,
            base_changeset: ChangesetId::hash_canonical(b"cs-1"),
            elapsed_ms: 42,
        },
        NdjsonEvent::ChangesetCommitted {
            changeset_id: ChangesetId::hash_canonical(b"cs-2"),
            seq: WalSeq(99),
        },
        NdjsonEvent::Diagnostic {
            level: "info".to_owned(),
            message: "cache hit rate 99.4%".to_owned(),
        },
        NdjsonEvent::Finished {
            exit_code: CliExitCode::Success,
            error: None,
        },
    ];
    for event in &events {
        let json = assert_json_round_trip(event)?;
        assert!(json["event"].is_string());
    }
    Ok(())
}
