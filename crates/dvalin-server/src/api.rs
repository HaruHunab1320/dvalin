//! Server-side refs, changesets, VCS endpoints, and checkout-free query APIs (`v1`).

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::{Path, State};
use dvalin_core::{
    CanonicalPath, CasStore, ChangesetId, DvalinError, EntryKind, MAX_MERKLE_WALK_DEPTH,
    MAX_MERKLE_WALK_ENTRIES, MAX_MERKLE_WALK_NODES, MetadataStore, Permission, RefRecord, RepoId,
    StoredChangeset, Tree, TreeId, affected_subtrees, diff_trees,
};
use dvalin_proto::v1::{
    AffectedPathsRequest, AffectedPathsResponse, AffectedSubtree, BlamePathRequest,
    BlamePathResponse, CommitRequest, CommitResponse, DiffChangesetsRequest,
    DiffChangesetsResponse, LandRequest, LandResponse, ListTreeRequest, ListTreeResponse,
    LogHistoryRequest, LogHistoryResponse, MergeRequest, MergeResponse, ReadFileRequest,
    ReadFileResponse, RebaseRequest, SignedCapabilityToken, TreeListingItem,
};
use serde_json::json;

use crate::audit::record_audit_event;
use crate::error::{ApiJson, ServerError};
use crate::transport::{ServerState, VerifiedToken};
use crate::vcs::{commit, land, load_differing_trees_from_cas, merge, rebase};

/// Maximum bytes returned in a single `read_file` response (`16 MiB`).
pub const MAX_READ_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum changeset count returned by `log_history` (`1_000`).
pub const MAX_LOG_LIMIT: usize = 1_000;

/// Maximum attribution entries returned by `blame_path` (`500`).
pub const MAX_BLAME_LIMIT: usize = 500;

async fn require_changeset(
    store: &dyn MetadataStore,
    repo: &RepoId,
    id: &ChangesetId,
) -> Result<StoredChangeset, ServerError> {
    store
        .get_changeset(repo, id)
        .await?
        .ok_or_else(|| ServerError::NotFound {
            entity: "changeset".to_owned(),
            key: id.to_hex(),
        })
}

async fn resolve_directory_tree(
    cas: &dyn CasStore,
    root: TreeId,
    directory: Option<&CanonicalPath>,
) -> Result<(TreeId, Tree, usize), ServerError> {
    let mut current_id = root;
    let mut current_tree = cas.get_tree(&current_id).await?;
    let mut depth = 0_usize;

    if let Some(dir) = directory {
        for segment in dir.segments() {
            depth = depth.saturating_add(1);
            if depth > MAX_MERKLE_WALK_DEPTH {
                return Err(ServerError::from(DvalinError::InvalidTree(format!(
                    "directory depth {depth} exceeds MAX_MERKLE_WALK_DEPTH ({MAX_MERKLE_WALK_DEPTH})"
                ))));
            }
            let entry = current_tree
                .get(segment)
                .ok_or_else(|| ServerError::NotFound {
                    entity: "directory".to_owned(),
                    key: dir.to_string(),
                })?;
            match entry.kind {
                EntryKind::Tree { id } => {
                    current_id = id;
                    current_tree = cas.get_tree(&id).await?;
                }
                EntryKind::Blob { .. } | EntryKind::Symlink { .. } => {
                    return Err(ServerError::InvalidRequest(format!(
                        "path `{dir}` traverses non-directory entry `{segment}`"
                    )));
                }
            }
        }
    }

    Ok((current_id, current_tree, depth))
}

async fn lookup_leaf_entry(
    cas: &dyn CasStore,
    root: TreeId,
    path: &CanonicalPath,
) -> Result<dvalin_core::TreeEntry, ServerError> {
    let segments: Vec<&str> = path.segments().collect();
    let Some((&leaf_name, dir_segments)) = segments.split_last() else {
        return Err(ServerError::InvalidRequest(
            "path must contain at least one segment".to_owned(),
        ));
    };
    if dir_segments.len() > MAX_MERKLE_WALK_DEPTH {
        return Err(ServerError::from(DvalinError::InvalidTree(format!(
            "path depth {} exceeds MAX_MERKLE_WALK_DEPTH ({MAX_MERKLE_WALK_DEPTH})",
            dir_segments.len()
        ))));
    }

    let mut current_tree = cas.get_tree(&root).await?;
    for &segment in dir_segments {
        let entry = current_tree
            .get(segment)
            .ok_or_else(|| ServerError::NotFound {
                entity: "path".to_owned(),
                key: path.to_string(),
            })?;
        match entry.kind {
            EntryKind::Tree { id } => {
                current_tree = cas.get_tree(&id).await?;
            }
            EntryKind::Blob { .. } | EntryKind::Symlink { .. } => {
                return Err(ServerError::NotFound {
                    entity: "path".to_owned(),
                    key: path.to_string(),
                });
            }
        }
    }

    current_tree
        .get(leaf_name)
        .cloned()
        .ok_or_else(|| ServerError::NotFound {
            entity: "path".to_owned(),
            key: path.to_string(),
        })
}

/// Lists all references in `repo` after enforcing `Read` capability and recording an audit event.
///
/// # Errors
///
/// Returns [`ServerError::PermissionDenied`] if unauthorized, or propagates storage errors.
pub async fn list_refs(
    state: &ServerState,
    token: &SignedCapabilityToken,
    repo: RepoId,
) -> Result<Vec<RefRecord>, ServerError> {
    state
        .authorize(token, &repo, Permission::Read, None, "/v1/refs/{repo}")
        .await?;

    let refs = state.store.list_refs(&repo).await?;
    record_audit_event(
        &*state.store,
        Some(&repo),
        &token.payload.subject,
        "refs.list",
        json!({ "count": refs.len() }),
    )
    .await?;

    Ok(refs)
}

/// Fetches a stored changeset by repository and ID after enforcing `Read` capability and auditing.
///
/// # Errors
///
/// Returns [`ServerError::PermissionDenied`] if unauthorized or [`ServerError::NotFound`] if the
/// changeset does not exist in `repo`.
pub async fn get_changeset(
    state: &ServerState,
    token: &SignedCapabilityToken,
    repo: RepoId,
    changeset_id: ChangesetId,
) -> Result<StoredChangeset, ServerError> {
    state
        .authorize(
            token,
            &repo,
            Permission::Read,
            None,
            "/v1/changesets/{repo}/{changeset_id}",
        )
        .await?;

    let stored = require_changeset(&*state.store, &repo, &changeset_id).await?;
    record_audit_event(
        &*state.store,
        Some(&repo),
        &token.payload.subject,
        "changeset.get",
        json!({ "changeset": changeset_id, "seq": stored.seq }),
    )
    .await?;

    Ok(stored)
}

/// Reads file bytes at `req.changeset` and `req.path` without a local checkout.
///
/// # Errors
///
/// Enforces `Permission::Read` on `req.path`, returning [`ServerError::NotFound`] if the
/// changeset, path, or blob is missing, or [`ServerError::InvalidRequest`] if `req.path` points
/// to a directory.
pub async fn read_file(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: ReadFileRequest,
) -> Result<ReadFileResponse, ServerError> {
    state
        .authorize(
            token,
            &req.repo,
            Permission::Read,
            Some(&req.path),
            "/v1/query/read",
        )
        .await?;

    let cs = require_changeset(&*state.store, &req.repo, &req.changeset).await?;
    let entry = lookup_leaf_entry(&*state.cas, cs.changeset.tree, &req.path).await?;
    let blob_id = match entry.kind {
        EntryKind::Blob { id, .. } | EntryKind::Symlink { target: id } => id,
        EntryKind::Tree { .. } => {
            return Err(ServerError::InvalidRequest(format!(
                "path `{}` is a directory, not a file",
                req.path
            )));
        }
    };

    let raw = state.cas.get_blob(&blob_id).await?;
    let total_size = u64::try_from(raw.len())
        .map_err(|_| ServerError::Internal("blob length exceeds u64::MAX".to_owned()))?;

    let start = match req.offset {
        Some(off) => usize::try_from(off).unwrap_or(usize::MAX).min(raw.len()),
        None => 0,
    };
    let remaining = &raw[start..];
    let max_take = req.limit_bytes.map_or(MAX_READ_FILE_BYTES, |limit| {
        usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .min(MAX_READ_FILE_BYTES)
    });
    let take = remaining.len().min(max_take);
    let data = remaining[..take].to_vec();
    let truncated = remaining.len() > take;

    record_audit_event(
        &*state.store,
        Some(&req.repo),
        &token.payload.subject,
        "query.read",
        json!({
            "changeset": req.changeset,
            "path": req.path,
            "bytes_returned": data.len(),
            "truncated": truncated,
        }),
    )
    .await?;

    Ok(ReadFileResponse {
        path: req.path,
        blob_id,
        mode: entry.mode,
        total_size,
        data,
        truncated,
    })
}

async fn collect_recursive_tree_entries(
    cas: &dyn CasStore,
    root_id: TreeId,
    root_dir: Option<&CanonicalPath>,
    root_tree: Tree,
    initial_depth: usize,
) -> Result<Vec<TreeListingItem>, ServerError> {
    enum TreeWalkStep {
        Enter {
            id: TreeId,
            prefix: Option<CanonicalPath>,
            depth: usize,
        },
        Exit {
            id: TreeId,
        },
    }

    let mut entries = Vec::new();
    let mut cached_trees = std::collections::BTreeMap::new();
    cached_trees.insert(root_id, root_tree);
    let mut active_trees = BTreeSet::new();
    let mut nodes_visited = 0_usize;
    let mut stack = vec![TreeWalkStep::Enter {
        id: root_id,
        prefix: root_dir.cloned(),
        depth: initial_depth,
    }];

    while let Some(step) = stack.pop() {
        match step {
            TreeWalkStep::Exit { id } => {
                active_trees.remove(&id);
            }
            TreeWalkStep::Enter { id, prefix, depth } => {
                if depth > MAX_MERKLE_WALK_DEPTH {
                    return Err(ServerError::from(DvalinError::InvalidTree(format!(
                        "Merkle tree walk depth {depth} exceeds MAX_MERKLE_WALK_DEPTH ({MAX_MERKLE_WALK_DEPTH})"
                    ))));
                }
                nodes_visited = nodes_visited.saturating_add(1);
                if nodes_visited > MAX_MERKLE_WALK_NODES {
                    return Err(ServerError::from(DvalinError::InvalidTree(format!(
                        "Merkle tree walk exceeded MAX_MERKLE_WALK_NODES ({MAX_MERKLE_WALK_NODES})"
                    ))));
                }
                if !active_trees.insert(id) {
                    return Err(ServerError::from(DvalinError::InvalidTree(format!(
                        "cycle detected in Merkle tree at `{id}`"
                    ))));
                }
                let loaded = match cached_trees.entry(id) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(cas.get_tree(&id).await?)
                    }
                };
                stack.push(TreeWalkStep::Exit { id });

                let mut child_steps = Vec::new();
                for entry in loaded.entries() {
                    if entries.len() >= MAX_MERKLE_WALK_ENTRIES {
                        return Err(ServerError::from(DvalinError::InvalidTree(format!(
                            "Merkle tree walk exceeded MAX_MERKLE_WALK_ENTRIES ({MAX_MERKLE_WALK_ENTRIES})"
                        ))));
                    }
                    let item_path = match &prefix {
                        None => CanonicalPath::parse(&entry.name)?,
                        Some(dir) => dir.join_segment(&entry.name)?,
                    };
                    entries.push(TreeListingItem {
                        path: item_path.clone(),
                        mode: entry.mode,
                        kind: entry.kind,
                    });
                    if let EntryKind::Tree { id: child_id } = entry.kind {
                        child_steps.push(TreeWalkStep::Enter {
                            id: child_id,
                            prefix: Some(item_path),
                            depth: depth.saturating_add(1),
                        });
                    }
                }
                for child in child_steps.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
    }

    Ok(entries)
}

/// Lists directory entries at `req.changeset` and optional `req.directory` without a checkout.
///
/// # Errors
///
/// Enforces `Permission::Read` on `req.directory`, returning [`ServerError::NotFound`] if the
/// changeset or directory does not exist, or [`ServerError::InvalidRequest`] if the target is a
/// file rather than a directory or exceeds `MAX_MERKLE_WALK_*` bounds.
pub async fn list_tree(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: ListTreeRequest,
) -> Result<ListTreeResponse, ServerError> {
    state
        .authorize(
            token,
            &req.repo,
            Permission::Read,
            req.directory.as_ref(),
            "/v1/query/tree",
        )
        .await?;

    let cs = require_changeset(&*state.store, &req.repo, &req.changeset).await?;
    let (tree_id, root_dir_tree, initial_depth) =
        resolve_directory_tree(&*state.cas, cs.changeset.tree, req.directory.as_ref()).await?;

    let mut entries = if req.recursive {
        collect_recursive_tree_entries(
            &*state.cas,
            tree_id,
            req.directory.as_ref(),
            root_dir_tree,
            initial_depth,
        )
        .await?
    } else {
        if root_dir_tree.len() > MAX_MERKLE_WALK_ENTRIES {
            return Err(ServerError::from(DvalinError::InvalidTree(format!(
                "directory listing exceeds MAX_MERKLE_WALK_ENTRIES ({MAX_MERKLE_WALK_ENTRIES})"
            ))));
        }
        let mut items = Vec::with_capacity(root_dir_tree.len());
        for entry in root_dir_tree.entries() {
            let path = match &req.directory {
                None => CanonicalPath::parse(&entry.name)?,
                Some(dir) => dir.join_segment(&entry.name)?,
            };
            items.push(TreeListingItem {
                path,
                mode: entry.mode,
                kind: entry.kind,
            });
        }
        items
    };

    entries.sort_by(|a, b| a.path.cmp(&b.path));

    record_audit_event(
        &*state.store,
        Some(&req.repo),
        &token.payload.subject,
        "query.tree",
        json!({
            "changeset": req.changeset,
            "directory": req.directory,
            "recursive": req.recursive,
            "count": entries.len(),
        }),
    )
    .await?;

    Ok(ListTreeResponse { tree_id, entries })
}

/// Computes path-level deltas between `req.base` and `req.target` using Merkle subtree pruning.
///
/// # Errors
///
/// Enforces `Permission::Read` on `req.path_prefix`, returning [`ServerError::NotFound`] if
/// either changeset or differing subtree is absent from storage.
pub async fn diff_changesets(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: DiffChangesetsRequest,
) -> Result<DiffChangesetsResponse, ServerError> {
    state
        .authorize(
            token,
            &req.repo,
            Permission::Read,
            req.path_prefix.as_ref(),
            "/v1/query/diff",
        )
        .await?;

    let base_cs = require_changeset(&*state.store, &req.repo, &req.base).await?;
    let target_cs = require_changeset(&*state.store, &req.repo, &req.target).await?;

    let mut deltas = if base_cs.changeset.tree == target_cs.changeset.tree {
        Vec::new()
    } else {
        let (old_map, new_map) = load_differing_trees_from_cas(
            &*state.cas,
            Some(base_cs.changeset.tree),
            Some(target_cs.changeset.tree),
        )
        .await?;
        diff_trees(
            Some(&base_cs.changeset.tree),
            Some(&target_cs.changeset.tree),
            &old_map,
            &new_map,
        )?
    };

    if let Some(prefix) = &req.path_prefix {
        deltas.retain(|delta| delta.path.starts_with_prefix(prefix));
    }

    record_audit_event(
        &*state.store,
        Some(&req.repo),
        &token.payload.subject,
        "query.diff",
        json!({
            "base": req.base,
            "target": req.target,
            "path_prefix": req.path_prefix,
            "delta_count": deltas.len(),
        }),
    )
    .await?;

    Ok(DiffChangesetsResponse {
        base_tree: base_cs.changeset.tree,
        target_tree: target_cs.changeset.tree,
        deltas,
    })
}

/// Walks first-parent changeset history starting from `req.head`.
///
/// # Errors
///
/// Enforces `Permission::Read`, returning [`ServerError::NotFound`] if `req.head` does not exist.
pub async fn log_history(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: LogHistoryRequest,
) -> Result<LogHistoryResponse, ServerError> {
    state
        .authorize(
            token,
            &req.repo,
            Permission::Read,
            None,
            "/v1/query/history",
        )
        .await?;

    let limit = req.limit.min(MAX_LOG_LIMIT);
    let changesets = state.store.log_history(&req.repo, &req.head, limit).await?;

    record_audit_event(
        &*state.store,
        Some(&req.repo),
        &token.payload.subject,
        "query.history",
        json!({
            "head": req.head,
            "limit": limit,
            "count": changesets.len(),
        }),
    )
    .await?;

    Ok(LogHistoryResponse { changesets })
}

/// Returns reverse-chronological changeset attributions touching `req.path` from `req.head`.
///
/// # Errors
///
/// Enforces `Permission::Read` on `req.path` and returns [`ServerError::NotFound`] if `req.head`
/// does not exist.
pub async fn blame_path(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: BlamePathRequest,
) -> Result<BlamePathResponse, ServerError> {
    state
        .authorize(
            token,
            &req.repo,
            Permission::Read,
            Some(&req.path),
            "/v1/query/blame",
        )
        .await?;

    let _ = require_changeset(&*state.store, &req.repo, &req.head).await?;
    let limit = req.limit.min(MAX_BLAME_LIMIT);
    let entries = state
        .store
        .blame_path(&req.repo, &req.head, &req.path, limit)
        .await?;

    record_audit_event(
        &*state.store,
        Some(&req.repo),
        &token.payload.subject,
        "query.blame",
        json!({
            "head": req.head,
            "path": req.path,
            "limit": limit,
            "count": entries.len(),
        }),
    )
    .await?;

    Ok(BlamePathResponse { entries })
}

/// Computes changed paths and modified directory subtree Merkle hashes between `req.base` and
/// `req.candidate`.
///
/// # Errors
///
/// Enforces `Permission::Read` and returns [`ServerError::NotFound`] if `req.base` or
/// `req.candidate` (or differing tree nodes) are missing.
pub async fn affected_paths(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: AffectedPathsRequest,
) -> Result<AffectedPathsResponse, ServerError> {
    state
        .authorize(
            token,
            &req.repo,
            Permission::Read,
            None,
            "/v1/query/affected",
        )
        .await?;

    let candidate_cs = require_changeset(&*state.store, &req.repo, &req.candidate).await?;
    let base_tree = match req.base {
        Some(base_id) => Some(
            require_changeset(&*state.store, &req.repo, &base_id)
                .await?
                .changeset
                .tree,
        ),
        None => None,
    };

    let (old_map, new_map) =
        load_differing_trees_from_cas(&*state.cas, base_tree, Some(candidate_cs.changeset.tree))
            .await?;

    let deltas = diff_trees(
        base_tree.as_ref(),
        Some(&candidate_cs.changeset.tree),
        &old_map,
        &new_map,
    )?;
    let raw_subtrees = affected_subtrees(
        base_tree.as_ref(),
        Some(&candidate_cs.changeset.tree),
        &old_map,
        &new_map,
    )?;

    let subtrees = raw_subtrees
        .into_iter()
        .map(|s| AffectedSubtree {
            directory: s.directory,
            old_tree: s.old_tree,
            new_tree: s.new_tree,
        })
        .collect::<Vec<_>>();

    record_audit_event(
        &*state.store,
        Some(&req.repo),
        &token.payload.subject,
        "query.affected",
        json!({
            "base": req.base,
            "candidate": req.candidate,
            "delta_count": deltas.len(),
            "subtree_count": subtrees.len(),
        }),
    )
    .await?;

    Ok(AffectedPathsResponse { deltas, subtrees })
}

pub(crate) async fn list_refs_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    Path(repo_raw): Path<String>,
) -> Result<Json<Vec<RefRecord>>, ServerError> {
    let repo = RepoId::parse(&repo_raw)?;
    Ok(Json(list_refs(&state, &token, repo).await?))
}

pub(crate) async fn get_changeset_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    Path((repo_raw, cs_raw)): Path<(String, String)>,
) -> Result<Json<StoredChangeset>, ServerError> {
    let repo = RepoId::parse(&repo_raw)?;
    let changeset_id = ChangesetId::from_hex(&cs_raw)?;
    Ok(Json(
        get_changeset(&state, &token, repo, changeset_id).await?,
    ))
}

pub(crate) async fn vcs_commit_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<CommitRequest>,
) -> Result<Json<CommitResponse>, ServerError> {
    Ok(Json(commit(&state, &token, req).await?))
}

pub(crate) async fn vcs_merge_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<MergeRequest>,
) -> Result<Json<MergeResponse>, ServerError> {
    Ok(Json(merge(&state, &token, req).await?))
}

pub(crate) async fn vcs_rebase_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<RebaseRequest>,
) -> Result<Json<MergeResponse>, ServerError> {
    Ok(Json(rebase(&state, &token, req).await?))
}

pub(crate) async fn vcs_land_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<LandRequest>,
) -> Result<Json<LandResponse>, ServerError> {
    Ok(Json(land(&state, &token, req).await?))
}

pub(crate) async fn query_read_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<ReadFileRequest>,
) -> Result<Json<ReadFileResponse>, ServerError> {
    Ok(Json(read_file(&state, &token, req).await?))
}

pub(crate) async fn query_tree_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<ListTreeRequest>,
) -> Result<Json<ListTreeResponse>, ServerError> {
    Ok(Json(list_tree(&state, &token, req).await?))
}

pub(crate) async fn query_diff_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<DiffChangesetsRequest>,
) -> Result<Json<DiffChangesetsResponse>, ServerError> {
    Ok(Json(diff_changesets(&state, &token, req).await?))
}

pub(crate) async fn query_history_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<LogHistoryRequest>,
) -> Result<Json<LogHistoryResponse>, ServerError> {
    Ok(Json(log_history(&state, &token, req).await?))
}

pub(crate) async fn query_blame_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<BlamePathRequest>,
) -> Result<Json<BlamePathResponse>, ServerError> {
    Ok(Json(blame_path(&state, &token, req).await?))
}

pub(crate) async fn query_affected_handler(
    State(state): State<ServerState>,
    VerifiedToken(token): VerifiedToken,
    ApiJson(req): ApiJson<AffectedPathsRequest>,
) -> Result<Json<AffectedPathsResponse>, ServerError> {
    Ok(Json(affected_paths(&state, &token, req).await?))
}
