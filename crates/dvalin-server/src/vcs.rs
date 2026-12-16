//! Server-side VCS operations: recursive `CasStore` snapshot loading/persisting,
//! `DAG` lowest common ancestor (`find_lca`), `commit`, `merge`, `rebase`, and optimistic `land`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use dvalin_core::{
    BlobId, CanonicalPath, CasRefOutcome, CasStore, Changeset, ChangesetBody, ChangesetId,
    DvalinError, EntryKind, FileMode, LeafKind, MerkleTreeSnapshot, MetadataStore, ObjectId,
    PathDelta, Permission, RefName, RepoId, StoredChangeset, Tree, TreeId, TreeMergeConflict,
    TreeMergeConflictKind, TreeMergeOutcome, WalSeq, build_merkle_tree, diff_trees, merge_trees,
};
use dvalin_proto::v1::{
    CommitRequest, CommitResponse, LandRequest, LandResponse, MergeConflictHunk, MergeRequest,
    MergeResponse, PathConflict, PathConflictKind, RebaseRequest, SignedCapabilityToken,
};
use serde_json::json;

use crate::audit::record_audit_event;
use crate::auth::current_epoch_ms;
use crate::error::ServerError;
use crate::transport::ServerState;

const MAX_LAND_RETRIES: usize = 64;

enum SnapshotWalkStep {
    Enter {
        id: TreeId,
        dir: Option<CanonicalPath>,
    },
    Exit {
        id: TreeId,
    },
}

/// Recursively loads a complete [`MerkleTreeSnapshot`] rooted at `root` from `cas`.
///
/// Reuses identical subtree [`TreeId`]s without duplicate `CasStore::get_tree` reads and rejects
/// malformed or cyclic directory DAGs.
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if any reachable tree node is missing from `cas`,
/// [`ServerError::HashMismatch`] on digest mismatch, or [`ServerError::InvalidRequest`] on
/// invalid tree entries or cycles.
pub async fn load_snapshot_from_cas(
    cas: &dyn CasStore,
    root: TreeId,
) -> Result<MerkleTreeSnapshot, ServerError> {
    let mut trees: BTreeMap<TreeId, Tree> = BTreeMap::new();
    let mut directory_hashes: BTreeMap<Option<CanonicalPath>, TreeId> = BTreeMap::new();
    let mut active: BTreeSet<TreeId> = BTreeSet::new();
    let mut stack = vec![SnapshotWalkStep::Enter {
        id: root,
        dir: None,
    }];

    while let Some(step) = stack.pop() {
        match step {
            SnapshotWalkStep::Exit { id } => {
                active.remove(&id);
            }
            SnapshotWalkStep::Enter { id, dir } => {
                if !active.insert(id) {
                    return Err(ServerError::from(DvalinError::InvalidTree(format!(
                        "cycle detected in Merkle tree at `{id}`"
                    ))));
                }

                let tree = match trees.entry(id) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        let fetched = cas.get_tree(&id).await?;
                        let computed = fetched.compute_id()?;
                        if computed != id {
                            return Err(ServerError::HashMismatch {
                                expected: id.to_hex(),
                                actual: computed.to_hex(),
                            });
                        }
                        slot.insert(fetched)
                    }
                };

                directory_hashes.insert(dir.clone(), id);
                stack.push(SnapshotWalkStep::Exit { id });

                let mut children = Vec::new();
                for entry in tree.entries() {
                    if let EntryKind::Tree { id: child_id } = entry.kind {
                        if entry.mode != FileMode::Directory {
                            return Err(ServerError::from(DvalinError::InvalidTree(format!(
                                "directory entry `{}` has non-directory mode {:?}",
                                entry.name, entry.mode
                            ))));
                        }
                        let child_dir = match &dir {
                            None => CanonicalPath::parse(&entry.name)?,
                            Some(parent) => parent.join_segment(&entry.name)?,
                        };
                        children.push(SnapshotWalkStep::Enter {
                            id: child_id,
                            dir: Some(child_dir),
                        });
                    }
                }
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
    }

    Ok(MerkleTreeSnapshot {
        root,
        trees,
        directory_hashes,
    })
}

/// Persists all directory [`Tree`] nodes of `snapshot` into `cas`, skipping trees already present.
///
/// # Errors
///
/// Propagates storage or serialization errors from `cas`, or [`ServerError::HashMismatch`] if a
/// stored tree digest disagrees with `snapshot`.
pub async fn persist_snapshot_to_cas(
    cas: &dyn CasStore,
    snapshot: &MerkleTreeSnapshot,
) -> Result<(), ServerError> {
    if snapshot.trees.is_empty() {
        return Ok(());
    }
    let tree_ids: Vec<TreeId> = snapshot.trees.keys().copied().collect();
    let obj_ids: Vec<ObjectId> = tree_ids.iter().copied().map(ObjectId::Tree).collect();
    let present = cas.has_many(&obj_ids).await?;

    for (tree_id, exists) in tree_ids.iter().zip(present) {
        if exists {
            continue;
        }
        let tree = snapshot
            .trees
            .get(tree_id)
            .ok_or_else(|| ServerError::Internal("missing tree in snapshot".to_owned()))?;
        let stored = cas.put_tree(tree).await?;
        if stored != *tree_id {
            return Err(ServerError::HashMismatch {
                expected: tree_id.to_hex(),
                actual: stored.to_hex(),
            });
        }
    }

    Ok(())
}

async fn persist_merge_outputs_to_cas(
    cas: &dyn CasStore,
    snapshot: &MerkleTreeSnapshot,
    merged_blobs: &BTreeMap<BlobId, Vec<u8>>,
) -> Result<(), ServerError> {
    if !merged_blobs.is_empty() {
        let blob_ids: Vec<BlobId> = merged_blobs.keys().copied().collect();
        let obj_ids: Vec<ObjectId> = blob_ids.iter().copied().map(ObjectId::Blob).collect();
        let present = cas.has_many(&obj_ids).await?;

        for (blob_id, exists) in blob_ids.iter().zip(present) {
            if exists {
                continue;
            }
            let bytes = merged_blobs
                .get(blob_id)
                .ok_or_else(|| ServerError::Internal("missing merged blob".to_owned()))?;
            let stored = cas.put_blob(bytes).await?;
            if stored != *blob_id {
                return Err(ServerError::HashMismatch {
                    expected: blob_id.to_hex(),
                    actual: stored.to_hex(),
                });
            }
        }
    }

    persist_snapshot_to_cas(cas, snapshot).await
}

/// Incrementally loads only differing [`Tree`] nodes between `old_root` and `new_root` from `cas`,
/// preserving `O(changed subtrees)` Merkle short-circuiting.
pub(crate) async fn load_differing_trees_from_cas(
    cas: &dyn CasStore,
    old_root: Option<TreeId>,
    new_root: Option<TreeId>,
) -> Result<(BTreeMap<TreeId, Tree>, BTreeMap<TreeId, Tree>), ServerError> {
    let mut old_trees = BTreeMap::new();
    let mut new_trees = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut visited_pairs = HashSet::new();

    queue.push_back((old_root, new_root));

    while let Some((old_opt, new_opt)) = queue.pop_front() {
        match (old_opt, new_opt) {
            (None, None) => {}
            (Some(oid), Some(nid)) if oid == nid => {}
            (old_side, new_side) => {
                if !visited_pairs.insert((old_side, new_side)) {
                    continue;
                }
                if let Some(oid) = old_side
                    && !old_trees.contains_key(&oid)
                {
                    let tree = cas.get_tree(&oid).await?;
                    old_trees.insert(oid, tree);
                }
                if let Some(nid) = new_side
                    && !new_trees.contains_key(&nid)
                {
                    let tree = cas.get_tree(&nid).await?;
                    new_trees.insert(nid, tree);
                }

                match (old_side, new_side) {
                    (Some(oid), None) => {
                        if let Some(t) = old_trees.get(&oid) {
                            for entry in t.entries() {
                                if let EntryKind::Tree { id } = entry.kind {
                                    queue.push_back((Some(id), None));
                                }
                            }
                        }
                    }
                    (None, Some(nid)) => {
                        if let Some(t) = new_trees.get(&nid) {
                            for entry in t.entries() {
                                if let EntryKind::Tree { id } = entry.kind {
                                    queue.push_back((None, Some(id)));
                                }
                            }
                        }
                    }
                    (Some(oid), Some(nid)) => {
                        let ot = old_trees.get(&oid).ok_or_else(|| {
                            ServerError::Internal("missing loaded old tree".to_owned())
                        })?;
                        let nt = new_trees.get(&nid).ok_or_else(|| {
                            ServerError::Internal("missing loaded new tree".to_owned())
                        })?;

                        let mut names: BTreeSet<&str> = BTreeSet::new();
                        for entry in ot.entries() {
                            names.insert(entry.name.as_str());
                        }
                        for entry in nt.entries() {
                            names.insert(entry.name.as_str());
                        }

                        for name in names {
                            let o_sub = ot.get(name).and_then(|e| match e.kind {
                                EntryKind::Tree { id } => Some(id),
                                _ => None,
                            });
                            let n_sub = nt.get(name).and_then(|e| match e.kind {
                                EntryKind::Tree { id } => Some(id),
                                _ => None,
                            });
                            if o_sub != n_sub {
                                queue.push_back((o_sub, n_sub));
                            }
                        }
                    }
                    (None, None) => {}
                }
            }
        }
    }

    Ok((old_trees, new_trees))
}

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

async fn collect_ancestors(
    store: &dyn MetadataStore,
    repo: &RepoId,
    start: ChangesetId,
) -> Result<HashMap<ChangesetId, (usize, WalSeq)>, ServerError> {
    let start_stored = require_changeset(store, repo, &start).await?;
    let mut distances: HashMap<ChangesetId, (usize, WalSeq)> = HashMap::new();
    let mut queue = VecDeque::new();

    distances.insert(start, (0, start_stored.seq));
    for parent in &start_stored.changeset.parents {
        queue.push_back((*parent, 1usize));
    }

    while let Some((cid, dist)) = queue.pop_front() {
        if distances.contains_key(&cid) {
            continue;
        }
        let Some(stored) = store.get_changeset(repo, &cid).await? else {
            continue;
        };
        distances.insert(cid, (dist, stored.seq));
        for parent in &stored.changeset.parents {
            if !distances.contains_key(parent) {
                queue.push_back((*parent, dist.saturating_add(1)));
            }
        }
    }

    Ok(distances)
}

/// Computes the deterministic Lowest Common Ancestor (`LCA`) of `ours` and `theirs` in `repo`'s
/// changeset parent `DAG`.
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if either `ours` or `theirs` does not exist in `store`,
/// [`ServerError::InvalidRequest`] if the two changesets share no common ancestor, or propagates
/// backend storage errors.
pub async fn find_lca(
    store: &dyn MetadataStore,
    repo: &RepoId,
    ours: &ChangesetId,
    theirs: &ChangesetId,
) -> Result<ChangesetId, ServerError> {
    let _ = require_changeset(store, repo, ours).await?;
    let _ = require_changeset(store, repo, theirs).await?;
    if ours == theirs {
        return Ok(*ours);
    }

    let ours_anc = collect_ancestors(store, repo, *ours).await?;
    let theirs_anc = collect_ancestors(store, repo, *theirs).await?;

    let best = ours_anc
        .iter()
        .filter_map(|(cid, &(d_o, seq))| {
            theirs_anc
                .get(cid)
                .map(|&(d_t, _)| ((d_o + d_t, d_o.max(d_t), Reverse(seq.0), *cid), *cid))
        })
        .min_by(|(key_a, _), (key_b, _)| key_a.cmp(key_b))
        .map(|(_, cid)| cid);

    best.ok_or_else(|| {
        ServerError::InvalidRequest(format!(
            "no common ancestor found between `{ours}` and `{theirs}` in `{repo}`"
        ))
    })
}

async fn is_ancestor(
    store: &dyn MetadataStore,
    repo: &RepoId,
    ancestor: &ChangesetId,
    descendant: &ChangesetId,
) -> Result<bool, ServerError> {
    if ancestor == descendant {
        return Ok(true);
    }
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(*descendant);
    queue.push_back(*descendant);

    while let Some(current) = queue.pop_front() {
        let Some(stored) = store.get_changeset(repo, &current).await? else {
            continue;
        };
        for parent in &stored.changeset.parents {
            if parent == ancestor {
                return Ok(true);
            }
            if visited.insert(*parent) {
                queue.push_back(*parent);
            }
        }
    }
    Ok(false)
}

async fn load_blobs_for_merge(
    cas: &dyn CasStore,
    base: &MerkleTreeSnapshot,
    ours: &MerkleTreeSnapshot,
    theirs: &MerkleTreeSnapshot,
) -> Result<BTreeMap<BlobId, Vec<u8>>, ServerError> {
    let base_leaves = base.flatten()?;
    let ours_leaves = ours.flatten()?;
    let theirs_leaves = theirs.flatten()?;

    let mut needed = BTreeSet::new();
    for (path, b_leaf) in &base_leaves {
        let (Some(o_leaf), Some(t_leaf)) = (ours_leaves.get(path), theirs_leaves.get(path)) else {
            continue;
        };
        if let (
            LeafKind::Blob { id: bid, .. },
            LeafKind::Blob { id: oid, .. },
            LeafKind::Blob { id: tid, .. },
        ) = (b_leaf.kind, o_leaf.kind, t_leaf.kind)
            && oid != tid
            && bid != oid
            && bid != tid
        {
            needed.insert(bid);
            needed.insert(oid);
            needed.insert(tid);
        }
    }

    let mut blobs = BTreeMap::new();
    for blob_id in needed {
        let bytes = cas.get_blob(&blob_id).await?;
        blobs.insert(blob_id, bytes);
    }
    Ok(blobs)
}

fn to_wire_conflict(conflict: TreeMergeConflict) -> PathConflict {
    PathConflict {
        path: conflict.path,
        kind: match conflict.kind {
            TreeMergeConflictKind::TextContent => PathConflictKind::TextContent,
            TreeMergeConflictKind::BinaryContent => PathConflictKind::BinaryContent,
            TreeMergeConflictKind::AddAdd => PathConflictKind::AddAdd,
            TreeMergeConflictKind::ModifyDelete => PathConflictKind::ModifyDelete,
            TreeMergeConflictKind::FileDirectory => PathConflictKind::FileDirectory,
        },
        hunks: conflict
            .hunks
            .into_iter()
            .map(|h| MergeConflictHunk {
                base_start_line: h.base_start_line,
                base_lines: h.base_lines,
                ours_lines: h.ours_lines,
                theirs_lines: h.theirs_lines,
            })
            .collect(),
    }
}

/// Core server-side commit execution (without HTTP auth wrapper).
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if the root tree or any parent changeset is missing,
/// [`ServerError::Conflict`] if `update_ref` CAS fails, or [`ServerError::InvalidRequest`] on
/// invalid deltas or ref preconditions.
pub async fn commit_changeset(
    cas: &dyn CasStore,
    store: &dyn MetadataStore,
    req: CommitRequest,
) -> Result<CommitResponse, ServerError> {
    if req.update_ref.is_none() && req.expected_ref_target.is_some() {
        return Err(ServerError::InvalidRequest(
            "expected_ref_target cannot be set without update_ref".to_owned(),
        ));
    }

    let _ = load_snapshot_from_cas(cas, req.tree).await?;
    for parent_id in &req.parents {
        let _ = require_changeset(store, &req.repo, parent_id).await?;
    }

    if let Some(ref_name) = &req.update_ref {
        let current = store.get_ref(&req.repo, ref_name).await?;
        let current_target = current.as_ref().map(|r| r.target);
        if current_target != req.expected_ref_target {
            return Err(ServerError::Conflict {
                resource: format!("ref:{ref_name}"),
                detail: format!(
                    "expected {:?}, found {:?}",
                    req.expected_ref_target, current_target
                ),
            });
        }
    }

    let changeset = Changeset::from_body(ChangesetBody {
        repo: req.repo.clone(),
        parents: req.parents,
        tree: req.tree,
        author: req.author,
        timestamp_ms: current_epoch_ms(),
        message: req.message,
        deltas: req.deltas,
        metadata: BTreeMap::new(),
    })?;

    let stored = store.append_changeset(&changeset).await?;

    let ref_version = if let Some(ref_name) = &req.update_ref {
        match store
            .compare_and_swap_ref(
                &req.repo,
                ref_name,
                req.expected_ref_target.as_ref(),
                &stored.changeset.id,
                stored.changeset.timestamp_ms,
            )
            .await?
        {
            CasRefOutcome::Updated { record } => Some(record.version),
            CasRefOutcome::Conflict { current } => {
                return Err(ServerError::Conflict {
                    resource: format!("ref:{ref_name}"),
                    detail: format!(
                        "concurrent ref update; current head is {:?}",
                        current.map(|r| r.target)
                    ),
                });
            }
        }
    } else {
        None
    };

    Ok(CommitResponse {
        changeset: stored.changeset,
        seq: stored.seq,
        ref_version,
    })
}

/// Executes an authorized server-side commit and records an audit event.
///
/// # Errors
///
/// Returns [`ServerError::PermissionDenied`] if the token lacks `Write` on any delta path (or
/// `Land` when `update_ref` is set), plus errors from [`commit_changeset`].
pub async fn commit(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: CommitRequest,
) -> Result<CommitResponse, ServerError> {
    if req.deltas.is_empty() {
        state
            .authorize(token, &req.repo, Permission::Write, None, "/v1/vcs/commit")
            .await?;
    } else {
        for delta in &req.deltas {
            state
                .authorize(
                    token,
                    &req.repo,
                    Permission::Write,
                    Some(&delta.path),
                    "/v1/vcs/commit",
                )
                .await?;
        }
    }
    if req.update_ref.is_some() {
        state
            .authorize(token, &req.repo, Permission::Land, None, "/v1/vcs/commit")
            .await?;
    }

    let repo = req.repo.clone();
    let update_ref = req.update_ref.clone();
    let response = commit_changeset(&*state.cas, &*state.store, req).await?;

    record_audit_event(
        &*state.store,
        Some(&repo),
        &token.payload.subject,
        "vcs.commit",
        json!({
            "changeset": response.changeset.id,
            "seq": response.seq,
            "update_ref": update_ref,
            "ref_version": response.ref_version,
        }),
    )
    .await?;

    Ok(response)
}

async fn perform_three_way_merge(
    cas: &dyn CasStore,
    store: &dyn MetadataStore,
    repo: &RepoId,
    base_id: ChangesetId,
    ours_cs: &Changeset,
    theirs_cs: &Changeset,
) -> Result<Result<(MerkleTreeSnapshot, Vec<PathDelta>), Vec<PathConflict>>, ServerError> {
    let base_cs = require_changeset(store, repo, &base_id).await?;
    let base_snap = load_snapshot_from_cas(cas, base_cs.changeset.tree).await?;
    let ours_snap = load_snapshot_from_cas(cas, ours_cs.tree).await?;
    let theirs_snap = load_snapshot_from_cas(cas, theirs_cs.tree).await?;

    let blobs = load_blobs_for_merge(cas, &base_snap, &ours_snap, &theirs_snap).await?;

    match merge_trees(&base_snap, &ours_snap, &theirs_snap, &blobs)? {
        TreeMergeOutcome::Clean {
            snapshot,
            merged_blobs,
        } => {
            persist_merge_outputs_to_cas(cas, &snapshot, &merged_blobs).await?;
            let deltas = diff_trees(
                Some(&ours_snap.root),
                Some(&snapshot.root),
                &ours_snap,
                &snapshot,
            )?;
            Ok(Ok((snapshot, deltas)))
        }
        TreeMergeOutcome::Conflicts(conflicts) => {
            let wire = conflicts.into_iter().map(to_wire_conflict).collect();
            Ok(Err(wire))
        }
    }
}

/// Core server-side 3-way merge execution (without HTTP auth wrapper).
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if changesets/trees/blobs are missing,
/// [`ServerError::Conflict`] if `target_ref` CAS fails, or [`ServerError::InvalidRequest`] if
/// automatic `LCA` selection finds no common ancestor.
pub async fn merge_changesets(
    cas: &dyn CasStore,
    store: &dyn MetadataStore,
    req: MergeRequest,
) -> Result<MergeResponse, ServerError> {
    let ours_stored = require_changeset(store, &req.repo, &req.ours).await?;
    let theirs_stored = require_changeset(store, &req.repo, &req.theirs).await?;
    let base_id = match req.base {
        Some(b) => {
            let _ = require_changeset(store, &req.repo, &b).await?;
            b
        }
        None => find_lca(store, &req.repo, &req.ours, &req.theirs).await?,
    };

    if let Some(ref_name) = &req.target_ref {
        let current = store.get_ref(&req.repo, ref_name).await?;
        let current_target = current.as_ref().map(|r| r.target);
        if current_target != Some(req.ours) {
            return Err(ServerError::Conflict {
                resource: format!("ref:{ref_name}"),
                detail: format!("expected {}, found {current_target:?}", req.ours),
            });
        }
    }

    match perform_three_way_merge(
        cas,
        store,
        &req.repo,
        base_id,
        &ours_stored.changeset,
        &theirs_stored.changeset,
    )
    .await?
    {
        Err(conflicts) => Ok(MergeResponse::Conflicts {
            base: base_id,
            conflicts,
        }),
        Ok((snapshot, deltas)) => {
            let merged_tree = snapshot.root;
            let cs = Changeset::from_body(ChangesetBody {
                repo: req.repo.clone(),
                parents: vec![req.ours, req.theirs],
                tree: merged_tree,
                author: req.author,
                timestamp_ms: current_epoch_ms(),
                message: req.message,
                deltas,
                metadata: BTreeMap::new(),
            })?;
            let stored = store.append_changeset(&cs).await?;

            if let Some(ref_name) = &req.target_ref {
                match store
                    .compare_and_swap_ref(
                        &req.repo,
                        ref_name,
                        Some(&req.ours),
                        &stored.changeset.id,
                        stored.changeset.timestamp_ms,
                    )
                    .await?
                {
                    CasRefOutcome::Updated { .. } => {}
                    CasRefOutcome::Conflict { current } => {
                        return Err(ServerError::Conflict {
                            resource: format!("ref:{ref_name}"),
                            detail: format!(
                                "concurrent ref update during merge; current is {:?}",
                                current.map(|r| r.target)
                            ),
                        });
                    }
                }
            }

            Ok(MergeResponse::Clean {
                changeset: stored.changeset,
                seq: stored.seq,
                merged_tree,
            })
        }
    }
}

/// Executes an authorized server-side 3-way merge and records an audit event.
///
/// # Errors
///
/// Enforces `Write` (and `Land` if `target_ref` is set), propagating errors from
/// [`merge_changesets`].
pub async fn merge(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: MergeRequest,
) -> Result<MergeResponse, ServerError> {
    state
        .authorize(token, &req.repo, Permission::Write, None, "/v1/vcs/merge")
        .await?;
    if req.target_ref.is_some() {
        state
            .authorize(token, &req.repo, Permission::Land, None, "/v1/vcs/merge")
            .await?;
    }

    let repo = req.repo.clone();
    let target_ref = req.target_ref.clone();
    let response = merge_changesets(&*state.cas, &*state.store, req).await?;

    let detail = match &response {
        MergeResponse::Clean {
            changeset,
            seq,
            merged_tree,
        } => json!({
            "status": "clean",
            "changeset": changeset.id,
            "seq": seq,
            "merged_tree": merged_tree,
            "target_ref": target_ref,
        }),
        MergeResponse::Conflicts { base, conflicts } => json!({
            "status": "conflicts",
            "base": base,
            "conflict_count": conflicts.len(),
        }),
    };
    record_audit_event(
        &*state.store,
        Some(&repo),
        &token.payload.subject,
        "vcs.merge",
        detail,
    )
    .await?;

    Ok(response)
}

async fn collect_replay_stack(
    store: &dyn MetadataStore,
    repo: &RepoId,
    source: ChangesetId,
    lca: ChangesetId,
    onto_ancestors: &HashMap<ChangesetId, (usize, WalSeq)>,
) -> Result<Vec<Changeset>, ServerError> {
    let mut stack = Vec::new();
    let mut visited = HashSet::new();
    let mut cursor = source;

    while cursor != lca && !onto_ancestors.contains_key(&cursor) {
        if !visited.insert(cursor) {
            return Err(ServerError::InvalidRequest(
                "cycle detected while collecting rebase stack".to_owned(),
            ));
        }
        let stored = require_changeset(store, repo, &cursor).await?;
        let next = stored.changeset.parents.first().copied();
        stack.push(stored.changeset);
        match next {
            Some(parent_id) => cursor = parent_id,
            None => break,
        }
    }

    stack.reverse();
    Ok(stack)
}

/// Core server-side rebase execution (without HTTP auth wrapper).
///
/// Replays commits from `source` back to `lca(onto, source)` sequentially onto `onto`.
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if changesets or trees are missing or
/// [`ServerError::InvalidRequest`] if no common ancestor exists.
pub async fn rebase_changeset(
    cas: &dyn CasStore,
    store: &dyn MetadataStore,
    req: RebaseRequest,
) -> Result<MergeResponse, ServerError> {
    let _ = require_changeset(store, &req.repo, &req.source).await?;
    let onto_stored = require_changeset(store, &req.repo, &req.onto).await?;
    let lca = find_lca(store, &req.repo, &req.onto, &req.source).await?;

    if lca == req.source {
        return Ok(MergeResponse::Clean {
            merged_tree: onto_stored.changeset.tree,
            seq: onto_stored.seq,
            changeset: onto_stored.changeset,
        });
    }

    let onto_ancestors = collect_ancestors(store, &req.repo, req.onto).await?;
    let replay = collect_replay_stack(store, &req.repo, req.source, lca, &onto_ancestors).await?;
    if replay.is_empty() {
        return Ok(MergeResponse::Clean {
            merged_tree: onto_stored.changeset.tree,
            seq: onto_stored.seq,
            changeset: onto_stored.changeset,
        });
    }

    let mut current_tip = onto_stored;
    for commit in replay {
        let base_id = commit.parents.first().copied().unwrap_or(lca);
        match perform_three_way_merge(
            cas,
            store,
            &req.repo,
            base_id,
            &current_tip.changeset,
            &commit,
        )
        .await?
        {
            Err(conflicts) => {
                return Ok(MergeResponse::Conflicts {
                    base: base_id,
                    conflicts,
                });
            }
            Ok((snapshot, deltas)) => {
                let rebased_cs = Changeset::from_body(ChangesetBody {
                    repo: req.repo.clone(),
                    parents: vec![current_tip.changeset.id],
                    tree: snapshot.root,
                    author: req.author.clone(),
                    timestamp_ms: current_epoch_ms(),
                    message: commit.message,
                    deltas,
                    metadata: commit.metadata,
                })?;
                current_tip = store.append_changeset(&rebased_cs).await?;
            }
        }
    }

    Ok(MergeResponse::Clean {
        merged_tree: current_tip.changeset.tree,
        seq: current_tip.seq,
        changeset: current_tip.changeset,
    })
}

/// Executes an authorized server-side rebase and records an audit event.
///
/// # Errors
///
/// Enforces `Permission::Write` and propagates errors from [`rebase_changeset`].
pub async fn rebase(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: RebaseRequest,
) -> Result<MergeResponse, ServerError> {
    state
        .authorize(token, &req.repo, Permission::Write, None, "/v1/vcs/rebase")
        .await?;

    let repo = req.repo.clone();
    let response = rebase_changeset(&*state.cas, &*state.store, req).await?;

    let detail = match &response {
        MergeResponse::Clean {
            changeset,
            seq,
            merged_tree,
        } => json!({
            "status": "clean",
            "changeset": changeset.id,
            "seq": seq,
            "merged_tree": merged_tree,
        }),
        MergeResponse::Conflicts { base, conflicts } => json!({
            "status": "conflicts",
            "base": base,
            "conflict_count": conflicts.len(),
        }),
    };
    record_audit_event(
        &*state.store,
        Some(&repo),
        &token.payload.subject,
        "vcs.rebase",
        detail,
    )
    .await?;

    Ok(response)
}

async fn try_create_new_ref(
    store: &dyn MetadataStore,
    repo: &RepoId,
    target_ref: &RefName,
    candidate: &StoredChangeset,
    expected_head: Option<ChangesetId>,
) -> Result<Option<LandResponse>, ServerError> {
    if let Some(expected) = expected_head {
        return Err(ServerError::Conflict {
            resource: format!("ref:{target_ref}"),
            detail: format!("expected head {expected}, but ref does not exist"),
        });
    }
    match store
        .compare_and_swap_ref(
            repo,
            target_ref,
            None,
            &candidate.changeset.id,
            current_epoch_ms(),
        )
        .await?
    {
        CasRefOutcome::Updated { record } => Ok(Some(LandResponse::Landed {
            head: record.target,
            ref_version: record.version,
            seq: candidate.seq,
        })),
        CasRefOutcome::Conflict { .. } => Ok(None),
    }
}

async fn try_land_onto_existing_ref(
    cas: &dyn CasStore,
    store: &dyn MetadataStore,
    req: &LandRequest,
    cand_stored: &StoredChangeset,
    current_head: ChangesetId,
    current_version: u64,
) -> Result<Option<LandResponse>, ServerError> {
    if let Some(expected) = req.expected_head
        && expected != current_head
    {
        return Err(ServerError::Conflict {
            resource: format!("ref:{}", req.target_ref),
            detail: format!("expected head {expected}, found {current_head}"),
        });
    }

    if current_head == cand_stored.changeset.id
        || is_ancestor(store, &req.repo, &cand_stored.changeset.id, &current_head).await?
    {
        let head_stored = require_changeset(store, &req.repo, &current_head).await?;
        return Ok(Some(LandResponse::Landed {
            head: current_head,
            ref_version: current_version,
            seq: head_stored.seq,
        }));
    }

    let (next_head, next_seq, ts) =
        if is_ancestor(store, &req.repo, &current_head, &cand_stored.changeset.id).await? {
            (
                cand_stored.changeset.id,
                cand_stored.seq,
                current_epoch_ms(),
            )
        } else {
            let current_stored = require_changeset(store, &req.repo, &current_head).await?;
            let base_id =
                find_lca(store, &req.repo, &current_head, &cand_stored.changeset.id).await?;
            match perform_three_way_merge(
                cas,
                store,
                &req.repo,
                base_id,
                &current_stored.changeset,
                &cand_stored.changeset,
            )
            .await?
            {
                Err(conflicts) => {
                    return Ok(Some(LandResponse::Conflicts {
                        current_head,
                        conflicts,
                    }));
                }
                Ok((snapshot, deltas)) => {
                    let merged_cs = Changeset::from_body(ChangesetBody {
                        repo: req.repo.clone(),
                        parents: vec![current_head, cand_stored.changeset.id],
                        tree: snapshot.root,
                        author: req.author.clone(),
                        timestamp_ms: current_epoch_ms(),
                        message: format!(
                            "land {}: {}",
                            cand_stored.changeset.id, cand_stored.changeset.message
                        ),
                        deltas,
                        metadata: BTreeMap::new(),
                    })?;
                    let merged_stored = store.append_changeset(&merged_cs).await?;
                    (
                        merged_stored.changeset.id,
                        merged_stored.seq,
                        merged_stored.changeset.timestamp_ms,
                    )
                }
            }
        };

    match store
        .compare_and_swap_ref(
            &req.repo,
            &req.target_ref,
            Some(&current_head),
            &next_head,
            ts,
        )
        .await?
    {
        CasRefOutcome::Updated { record } => Ok(Some(LandResponse::Landed {
            head: record.target,
            ref_version: record.version,
            seq: next_seq,
        })),
        CasRefOutcome::Conflict { .. } => Ok(None),
    }
}

/// Core server-side optimistic landing with bounded auto-merge CAS retry loop.
///
/// # Errors
///
/// Returns [`ServerError::NotFound`] if the candidate changeset or reachable trees/blobs are
/// missing, or [`ServerError::Conflict`] if `expected_head` fails strict CAS or retries exhaust
/// under sustained contention.
pub async fn land_changeset(
    cas: &dyn CasStore,
    store: &dyn MetadataStore,
    req: LandRequest,
) -> Result<LandResponse, ServerError> {
    let cand_stored = require_changeset(store, &req.repo, &req.changeset).await?;

    for attempt in 0..MAX_LAND_RETRIES {
        let outcome = match store.get_ref(&req.repo, &req.target_ref).await? {
            None => {
                try_create_new_ref(
                    store,
                    &req.repo,
                    &req.target_ref,
                    &cand_stored,
                    req.expected_head,
                )
                .await?
            }
            Some(ref_rec) => {
                try_land_onto_existing_ref(
                    cas,
                    store,
                    &req,
                    &cand_stored,
                    ref_rec.target,
                    ref_rec.version,
                )
                .await?
            }
        };

        if let Some(response) = outcome {
            return Ok(response);
        }

        if attempt + 1 < MAX_LAND_RETRIES {
            tokio::task::yield_now().await;
        }
    }

    Err(ServerError::Conflict {
        resource: format!("ref:{}", req.target_ref),
        detail: format!("exceeded {MAX_LAND_RETRIES} optimistic land retries under contention"),
    })
}

/// Executes an authorized server-side optimistic land and records an audit event.
///
/// # Errors
///
/// Enforces `Permission::Land` and propagates errors from [`land_changeset`].
pub async fn land(
    state: &ServerState,
    token: &SignedCapabilityToken,
    req: LandRequest,
) -> Result<LandResponse, ServerError> {
    state
        .authorize(token, &req.repo, Permission::Land, None, "/v1/vcs/land")
        .await?;

    let repo = req.repo.clone();
    let target_ref = req.target_ref.clone();
    let candidate = req.changeset;
    let response = land_changeset(&*state.cas, &*state.store, req).await?;

    let detail = match &response {
        LandResponse::Landed {
            head,
            ref_version,
            seq,
        } => json!({
            "status": "landed",
            "candidate": candidate,
            "target_ref": target_ref,
            "head": head,
            "ref_version": ref_version,
            "seq": seq,
        }),
        LandResponse::Conflicts {
            current_head,
            conflicts,
        } => json!({
            "status": "conflicts",
            "candidate": candidate,
            "target_ref": target_ref,
            "current_head": current_head,
            "conflict_count": conflicts.len(),
        }),
    };
    record_audit_event(
        &*state.store,
        Some(&repo),
        &token.payload.subject,
        "vcs.land",
        detail,
    )
    .await?;

    Ok(response)
}

/// Helper used by tests/callers to construct a snapshot from raw `(path, mode, data)` entries
/// and persist all blobs and directory trees into `cas`.
///
/// # Errors
///
/// Returns [`ServerError`] on invalid paths, tree construction errors, or CAS persistence errors.
pub async fn build_and_persist_snapshot(
    cas: &dyn CasStore,
    files: &[(&str, FileMode, &[u8])],
) -> Result<MerkleTreeSnapshot, ServerError> {
    let mut leaves = Vec::with_capacity(files.len());
    for &(raw_path, mode, bytes) in files {
        let path = CanonicalPath::parse(raw_path)?;
        let blob_id = cas.put_blob(bytes).await?;
        let kind = match mode {
            FileMode::Symlink => LeafKind::Symlink { target: blob_id },
            FileMode::Regular | FileMode::Executable => {
                let size = u64::try_from(bytes.len())
                    .map_err(|_| ServerError::Internal("blob size exceeds u64::MAX".to_owned()))?;
                LeafKind::Blob { id: blob_id, size }
            }
            FileMode::Directory => {
                return Err(ServerError::InvalidRequest(format!(
                    "cannot pass directory mode for leaf `{raw_path}`"
                )));
            }
        };
        leaves.push(dvalin_core::LeafEntry::new(path, mode, kind)?);
    }

    let snapshot = build_merkle_tree(leaves)?;
    persist_snapshot_to_cas(cas, &snapshot).await?;
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
    use dvalin_core::{ActorId, DeltaKind};
    use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};

    type BoxError = Box<dyn std::error::Error>;

    async fn add_commit(
        cas: &dyn CasStore,
        store: &dyn MetadataStore,
        repo: &RepoId,
        parents: Vec<ChangesetId>,
        files: &[(&str, FileMode, &[u8])],
        msg: &str,
    ) -> Result<ChangesetId, BoxError> {
        let snap = build_and_persist_snapshot(cas, files).await?;
        let resp = commit_changeset(
            cas,
            store,
            CommitRequest {
                repo: repo.clone(),
                parents,
                tree: snap.root,
                author: ActorId::parse("agent:vcs-unit")?,
                message: msg.to_owned(),
                deltas: vec![PathDelta {
                    path: CanonicalPath::parse("a.txt")?,
                    kind: DeltaKind::Modified,
                }],
                update_ref: None,
                expected_ref_target: None,
            },
        )
        .await?;
        Ok(resp.changeset.id)
    }

    #[tokio::test]
    async fn find_lca_and_multi_commit_stack_rebase_work_cleanly() -> Result<(), BoxError> {
        let dir = tempfile::tempdir()?;
        let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path().join("cas")))?;
        let store =
            SqliteMetadataStore::open(SqliteStoreConfig::new(dir.path().join("meta.db"))).await?;
        let repo = RepoId::parse("dvalin")?;

        let root = add_commit(
            &cas,
            &store,
            &repo,
            Vec::new(),
            &[("a.txt", FileMode::Regular, b"a0\n")],
            "root",
        )
        .await?;
        let b1 = add_commit(
            &cas,
            &store,
            &repo,
            vec![root],
            &[
                ("a.txt", FileMode::Regular, b"a0\n"),
                ("b.txt", FileMode::Regular, b"b1\n"),
            ],
            "b1",
        )
        .await?;
        let s1 = add_commit(
            &cas,
            &store,
            &repo,
            vec![root],
            &[
                ("a.txt", FileMode::Regular, b"a1\n"),
                ("s1.txt", FileMode::Regular, b"s1\n"),
            ],
            "s1",
        )
        .await?;
        let s2 = add_commit(
            &cas,
            &store,
            &repo,
            vec![s1],
            &[
                ("a.txt", FileMode::Regular, b"a1\n"),
                ("s1.txt", FileMode::Regular, b"s1\n"),
                ("s2.txt", FileMode::Regular, b"s2\n"),
            ],
            "s2",
        )
        .await?;

        assert_eq!(find_lca(&store, &repo, &b1, &s2).await?, root);

        let rebased = rebase_changeset(
            &cas,
            &store,
            RebaseRequest {
                repo: repo.clone(),
                source: s2,
                onto: b1,
                author: ActorId::parse("agent:vcs-unit")?,
            },
        )
        .await?;

        let MergeResponse::Clean {
            changeset,
            merged_tree,
            ..
        } = rebased
        else {
            return Err("expected clean multi-commit rebase".into());
        };
        assert_eq!(changeset.parents.len(), 1);
        assert_ne!(changeset.parents[0], b1);
        let p1 = store
            .get_changeset(&repo, &changeset.parents[0])
            .await?
            .ok_or("missing intermediate rebased commit")?;
        assert_eq!(p1.changeset.parents, vec![b1]);

        let loaded = load_snapshot_from_cas(&cas, merged_tree).await?;
        let leaves = loaded.flatten()?;
        assert!(leaves.contains_key(&CanonicalPath::parse("b.txt")?));
        assert!(leaves.contains_key(&CanonicalPath::parse("s1.txt")?));
        assert!(leaves.contains_key(&CanonicalPath::parse("s2.txt")?));
        Ok(())
    }
}
