//! Git-to-Dvalin history importer backed by `git fast-export`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CasRefOutcome, CasStore, Changeset, ChangesetBody, ChangesetId,
    FileMode, LeafEntry, LeafKind, MAX_PATH_BYTES, MerkleTreeSnapshot, MetadataStore, RefName,
    RepoId, TreeId, build_merkle_tree, diff_trees, validate_symlink_target,
};
use tokio::process::Command;

use crate::error::{GitBridgeError, Result};

const MAX_ACTOR_ID_BYTES: usize = 256;

/// Configuration for importing a Git repository into Dvalin via [`GitImporter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitImportConfig {
    /// Target Dvalin repository identifier.
    pub repo: RepoId,
    /// Filesystem path to the source Git repository (working tree or bare repo).
    pub source_repo: PathBuf,
    /// Optional list of Git refs or revision ranges to export (empty imports `--all`).
    pub refs: Vec<String>,
    /// Optional commit bound passed as `-n <max_commits>` to `git fast-export`.
    pub max_commits: Option<usize>,
    /// Whether to pass `--full-tree` to `git fast-export` (recommended for bounded imports).
    pub full_tree: bool,
    /// Explicit ref update timestamp in milliseconds since Unix epoch (`None` uses wall clock).
    pub ref_updated_at_ms: Option<i64>,
}

impl GitImportConfig {
    /// Creates a [`GitImportConfig`] for `repo` and `source_repo` importing all refs with
    /// `--full-tree` enabled.
    #[must_use]
    pub fn new(repo: RepoId, source_repo: impl Into<PathBuf>) -> Self {
        Self {
            repo,
            source_repo: source_repo.into(),
            refs: Vec::new(),
            max_commits: None,
            full_tree: true,
            ref_updated_at_ms: None,
        }
    }

    /// Restricts the import to specific Git refs or revision ranges.
    #[must_use]
    pub fn with_refs(mut self, refs: Vec<String>) -> Self {
        self.refs = refs;
        self
    }

    /// Caps the maximum number of commits exported from each selected ref.
    #[must_use]
    pub const fn with_max_commits(mut self, max_commits: Option<usize>) -> Self {
        self.max_commits = max_commits;
        self
    }

    /// Enables or disables `--full-tree` emission in `git fast-export`.
    #[must_use]
    pub const fn with_full_tree(mut self, full_tree: bool) -> Self {
        self.full_tree = full_tree;
        self
    }

    /// Overrides the ref CAS timestamp recorded in [`MetadataStore`].
    #[must_use]
    pub const fn with_ref_updated_at_ms(mut self, updated_at_ms: Option<i64>) -> Self {
        self.ref_updated_at_ms = updated_at_ms;
        self
    }
}

/// Summary report produced by [`GitImporter::import`] or [`GitImporter::import_stream`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Total Git commits translated into Dvalin [`Changeset`] records.
    pub commits_imported: usize,
    /// Number of unique content-addressed blobs persisted to [`CasStore`].
    pub blobs_stored: usize,
    /// Number of unique canonical [`Tree`] nodes persisted to [`CasStore`].
    pub trees_stored: usize,
    /// Final Dvalin refs updated by this import, keyed by [`RefName`].
    pub imported_refs: BTreeMap<RefName, ChangesetId>,
    /// Primary imported head [`ChangesetId`] (`HEAD`, `refs/heads/main`, `refs/heads/master`, or last commit).
    pub head_changeset: Option<ChangesetId>,
    /// Lookup map from Git commit hex SHA to imported Dvalin [`ChangesetId`].
    pub git_commit_map: BTreeMap<String, ChangesetId>,
    /// Reverse lookup map from Dvalin [`ChangesetId`] to source Git commit hex SHA.
    pub dvalin_commit_map: BTreeMap<ChangesetId, String>,
}

impl ImportReport {
    /// Returns the imported [`ChangesetId`] corresponding to `git_sha`, if present.
    #[must_use]
    pub fn changeset_for_git(&self, git_sha: &str) -> Option<ChangesetId> {
        self.git_commit_map.get(git_sha).copied()
    }

    /// Returns the source Git commit SHA corresponding to `changeset_id`, if present.
    #[must_use]
    pub fn git_for_changeset(&self, changeset_id: &ChangesetId) -> Option<&str> {
        self.dvalin_commit_map.get(changeset_id).map(String::as_str)
    }
}

/// Bidirectional importer translating `git fast-export` streams into Dvalin CAS objects,
/// Merkle trees, changesets, and refs.
#[derive(Clone)]
pub struct GitImporter {
    cas: Arc<dyn CasStore>,
    metadata: Arc<dyn MetadataStore>,
}

impl std::fmt::Debug for GitImporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitImporter").finish_non_exhaustive()
    }
}

impl GitImporter {
    /// Constructs a [`GitImporter`] backed by `cas` and `metadata`.
    #[must_use]
    pub fn new(cas: Arc<dyn CasStore>, metadata: Arc<dyn MetadataStore>) -> Self {
        Self { cas, metadata }
    }

    /// Imports commits, trees, blobs, and refs from `config.source_repo` using
    /// `git -c core.quotepath=false fast-export`.
    ///
    /// # Errors
    ///
    /// Returns [`GitBridgeError::InvalidConfig`] if configuration contains invalid rev args,
    /// [`GitBridgeError::GitCommand`] if `git fast-export` fails,
    /// [`GitBridgeError::FastExportParse`] on malformed stream output,
    /// [`GitBridgeError::UnsupportedFileMode`] for unsupported modes (such as `160000`),
    /// [`GitBridgeError::Core`] on path/symlink/Merkle/storage validation failures, or
    /// [`GitBridgeError::RefConflict`] if a concurrent writer moves a ref during import.
    pub async fn import(&self, config: &GitImportConfig) -> Result<ImportReport> {
        validate_import_config(config)?;
        if config.max_commits == Some(0) {
            return Ok(ImportReport::default());
        }

        let stream = run_git_fast_export(config).await?;
        let git_head = resolve_git_head_info(&config.source_repo).await;
        self.import_stream_with_context(config, &stream, Some(&config.source_repo), git_head)
            .await
    }

    /// Imports a raw `git fast-export` byte stream into `config.repo`.
    ///
    /// Primarily useful for deterministic stream testing or offline pre-captured streams.
    ///
    /// # Errors
    ///
    /// Returns [`GitBridgeError::FastExportParse`], [`GitBridgeError::UnsupportedFileMode`],
    /// [`GitBridgeError::Core`], or [`GitBridgeError::RefConflict`] on invalid stream contents or
    /// storage errors.
    pub async fn import_stream(
        &self,
        config: &GitImportConfig,
        stream: &[u8],
    ) -> Result<ImportReport> {
        validate_import_config(config)?;
        if config.max_commits == Some(0) {
            return Ok(ImportReport::default());
        }
        self.import_stream_with_context(config, stream, None, GitHeadInfo::default())
            .await
    }

    async fn import_stream_with_context(
        &self,
        config: &GitImportConfig,
        stream: &[u8],
        source_repo: Option<&Path>,
        git_head: GitHeadInfo,
    ) -> Result<ImportReport> {
        let mut state = ImportState::new(source_repo);
        let mut cursor = FastExportCursor::new(stream);

        while !cursor.is_eof() {
            cursor.skip_blank_lines();
            let Some(line) = cursor.read_line()? else {
                break;
            };
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "done" {
                break;
            }
            if line == "blob" {
                self.parse_and_store_blob(&mut cursor, &mut state).await?;
            } else if let Some(ref_raw) = line.strip_prefix("commit ") {
                self.parse_and_store_commit(&mut cursor, config, ref_raw, &mut state)
                    .await?;
            } else if let Some(ref_raw) = line.strip_prefix("reset ") {
                parse_reset(&mut cursor, ref_raw, &mut state)?;
            } else if let Some(tag_raw) = line.strip_prefix("tag ") {
                parse_tag(&mut cursor, tag_raw, &mut state)?;
            } else if !is_ignorable_directive(line) {
                return Err(GitBridgeError::FastExportParse {
                    line: cursor.line(),
                    reason: format!("unexpected fast-export command `{line}`"),
                });
            }
        }

        let updated_at_ms = config.ref_updated_at_ms.unwrap_or_else(current_epoch_ms);
        self.commit_imported_refs(&config.repo, &state.ref_targets, updated_at_ms)
            .await?;

        let head_changeset = resolve_report_head(&state, &git_head);

        Ok(ImportReport {
            commits_imported: state.commits_imported,
            blobs_stored: state.blobs_stored,
            trees_stored: state.trees_stored,
            imported_refs: state.ref_targets,
            head_changeset,
            git_commit_map: state.git_commit_map,
            dvalin_commit_map: state.dvalin_commit_map,
        })
    }

    async fn parse_and_store_blob(
        &self,
        cursor: &mut FastExportCursor<'_>,
        state: &mut ImportState<'_>,
    ) -> Result<()> {
        let mut mark: Option<u64> = None;
        let mut original_oid: Option<String> = None;
        let payload: &[u8];

        loop {
            let line = cursor.read_required_line("expected blob header or data")?;
            if let Some(mark_raw) = line.strip_prefix("mark :") {
                mark = Some(parse_mark_number(mark_raw, cursor.line())?);
            } else if let Some(oid_raw) = line.strip_prefix("original-oid ") {
                original_oid = Some(oid_raw.trim().to_owned());
            } else if let Some(len_raw) = line.strip_prefix("data ") {
                let byte_len = parse_data_len(len_raw, cursor.line())?;
                payload = cursor.read_exact_bytes(byte_len)?;
                cursor.consume_optional_lf();
                break;
            } else {
                return Err(GitBridgeError::FastExportParse {
                    line: cursor.line(),
                    reason: format!("unexpected directive inside blob: `{line}`"),
                });
            }
        }

        let stored = self.persist_blob(payload, state).await?;
        if let Some(mark_id) = mark {
            state.blobs_by_mark.insert(mark_id, stored.clone());
        }
        if let Some(oid) = original_oid {
            state.blobs_by_oid.insert(oid, stored);
        }
        Ok(())
    }

    async fn parse_and_store_commit(
        &self,
        cursor: &mut FastExportCursor<'_>,
        config: &GitImportConfig,
        ref_raw: &str,
        state: &mut ImportState<'_>,
    ) -> Result<()> {
        let ref_name = RefName::parse(ref_raw.trim())?;
        let header = parse_commit_header(cursor)?;
        let body = self.parse_commit_body(cursor, state).await?;

        let (parents, primary_parent) = resolve_commit_parents(
            &ref_name,
            body.from_refish.as_deref(),
            &body.merge_refishes,
            body.has_deleteall,
            state,
            cursor.line(),
        )?;

        let mut leaves = if body.has_deleteall {
            BTreeMap::new()
        } else if let Some(ref parent) = primary_parent {
            parent.leaves.clone()
        } else {
            BTreeMap::new()
        };

        self.apply_file_ops(&body.file_ops, &mut leaves, state)
            .await?;

        let snapshot = build_merkle_tree(leaves.values().cloned())?;
        for (tree_id, tree) in &snapshot.trees {
            if state.seen_trees.insert(*tree_id) {
                self.cas.put_tree(tree).await?;
                state.trees_stored += 1;
            }
        }

        let empty_trees = BTreeMap::new();
        let deltas = match &primary_parent {
            Some(parent) => diff_trees(
                Some(&parent.snapshot.root),
                Some(&snapshot.root),
                &parent.snapshot,
                &snapshot,
            )?,
            None => diff_trees(None, Some(&snapshot.root), &empty_trees, &snapshot)?,
        };

        let changeset =
            build_imported_changeset(&config.repo, &header, parents, &snapshot, deltas)?;
        let _stored = self.metadata.append_changeset(&changeset).await?;

        record_imported_commit(
            state,
            ref_name,
            header.mark,
            header.original_oid,
            changeset.id,
            leaves,
            snapshot,
        );
        Ok(())
    }

    async fn parse_commit_body(
        &self,
        cursor: &mut FastExportCursor<'_>,
        state: &mut ImportState<'_>,
    ) -> Result<ParsedCommitBody> {
        let mut from_refish = None;
        let mut merge_refishes = Vec::new();
        let mut file_ops = Vec::new();
        let mut has_deleteall = false;
        let mut parsed_any_subcommand = false;

        loop {
            if cursor.is_eof() {
                break;
            }
            if cursor.peek_byte() == Some(b'\n') {
                if parsed_any_subcommand || !cursor.next_line_after_lf_is_commit_subcommand() {
                    cursor.consume_optional_lf();
                    break;
                }
                cursor.consume_optional_lf();
            }

            let Some(peek) = cursor.peek_line()? else {
                break;
            };
            if peek.is_empty() || !is_commit_subcommand(peek) {
                break;
            }
            let line = cursor.read_required_line("expected commit subcommand")?;
            parsed_any_subcommand = true;

            if let Some(refish) = line.strip_prefix("from ") {
                from_refish = Some(refish.trim().to_owned());
            } else if let Some(refish) = line.strip_prefix("merge ") {
                merge_refishes.push(refish.trim().to_owned());
            } else if line == "deleteall" {
                has_deleteall = true;
                file_ops.push(ParsedFileOp::DeleteAll);
            } else if let Some(rest) = line.strip_prefix("M ") {
                let op = self.parse_modify_op(cursor, rest, state).await?;
                file_ops.push(op);
            } else if let Some(rest) = line.strip_prefix("D ") {
                let path = parse_canonical_path_only(rest, cursor.line())?;
                file_ops.push(ParsedFileOp::Delete(path));
            } else if let Some(rest) = line.strip_prefix("C ") {
                let (src, dst) = parse_two_canonical_paths(rest, cursor.line())?;
                file_ops.push(ParsedFileOp::Copy { src, dst });
            } else if let Some(rest) = line.strip_prefix("R ") {
                let (src, dst) = parse_two_canonical_paths(rest, cursor.line())?;
                file_ops.push(ParsedFileOp::Rename { src, dst });
            } else if line.starts_with("N ") {
                return Err(GitBridgeError::FastExportParse {
                    line: cursor.line(),
                    reason: "unsupported fast-import note command `N` inside commit".to_owned(),
                });
            }
        }

        Ok(ParsedCommitBody {
            from_refish,
            merge_refishes,
            file_ops,
            has_deleteall,
        })
    }

    async fn parse_modify_op(
        &self,
        cursor: &mut FastExportCursor<'_>,
        rest: &str,
        state: &mut ImportState<'_>,
    ) -> Result<ParsedFileOp> {
        let err_line = cursor.line();
        let mut parts = rest.splitn(3, ' ');
        let mode_raw = parts
            .next()
            .ok_or_else(|| GitBridgeError::FastExportParse {
                line: err_line,
                reason: "missing file mode in `M` directive".to_owned(),
            })?;
        let dataref_raw = parts
            .next()
            .ok_or_else(|| GitBridgeError::FastExportParse {
                line: err_line,
                reason: "missing dataref in `M` directive".to_owned(),
            })?;
        let path_raw = parts
            .next()
            .ok_or_else(|| GitBridgeError::FastExportParse {
                line: err_line,
                reason: "missing path in `M` directive".to_owned(),
            })?;

        let path = parse_canonical_path_only(path_raw, err_line)?;
        let mode = parse_git_file_mode(mode_raw, &path)?;

        let blob = if dataref_raw == "inline" {
            let data_line = cursor.read_required_line("expected `data <N>` for inline `M`")?;
            let len_raw =
                data_line
                    .strip_prefix("data ")
                    .ok_or_else(|| GitBridgeError::FastExportParse {
                        line: cursor.line(),
                        reason: format!("expected `data <N>` after inline `M`, got `{data_line}`"),
                    })?;
            let byte_len = parse_data_len(len_raw, cursor.line())?;
            let payload = cursor.read_exact_bytes(byte_len)?;
            BlobSource::Stored(self.persist_blob(payload, state).await?)
        } else {
            BlobSource::Ref(dataref_raw.to_owned())
        };

        Ok(ParsedFileOp::Modify { mode, blob, path })
    }

    async fn apply_file_ops(
        &self,
        ops: &[ParsedFileOp],
        leaves: &mut BTreeMap<CanonicalPath, LeafEntry>,
        state: &mut ImportState<'_>,
    ) -> Result<()> {
        for op in ops {
            match op {
                ParsedFileOp::DeleteAll => leaves.clear(),
                ParsedFileOp::Delete(path) => {
                    if leaves.remove(path).is_none() {
                        leaves.retain(|candidate, _| !candidate.starts_with_prefix(path));
                    }
                }
                ParsedFileOp::Copy { src, dst } => {
                    apply_copy_or_rename(leaves, src, dst, false)?;
                }
                ParsedFileOp::Rename { src, dst } => {
                    apply_copy_or_rename(leaves, src, dst, true)?;
                }
                ParsedFileOp::Modify { mode, blob, path } => {
                    let stored = self.resolve_blob_source(blob, state).await?;
                    clear_conflicting_paths(leaves, path);
                    let leaf = self.build_leaf_entry(path.clone(), *mode, &stored).await?;
                    leaves.insert(path.clone(), leaf);
                }
            }
        }
        Ok(())
    }

    async fn resolve_blob_source(
        &self,
        source: &BlobSource,
        state: &mut ImportState<'_>,
    ) -> Result<StoredBlob> {
        match source {
            BlobSource::Stored(blob) => Ok(blob.clone()),
            BlobSource::Ref(dataref) => {
                if let Some(mark_raw) = dataref.strip_prefix(':') {
                    let mark_id = mark_raw.parse::<u64>().map_err(|_| {
                        GitBridgeError::Translation(format!("invalid blob mark `{dataref}`"))
                    })?;
                    return state.blobs_by_mark.get(&mark_id).cloned().ok_or_else(|| {
                        GitBridgeError::Translation(format!(
                            "unknown blob mark `:{mark_id}` in fast-export stream"
                        ))
                    });
                }
                if let Some(cached) = state.blobs_by_oid.get(dataref) {
                    return Ok(cached.clone());
                }
                if let Some(repo_path) = state.source_repo {
                    let raw = read_git_blob_fallback(repo_path, dataref).await?;
                    let stored = self.persist_blob(&raw, state).await?;
                    state.blobs_by_oid.insert(dataref.clone(), stored.clone());
                    return Ok(stored);
                }
                Err(GitBridgeError::Translation(format!(
                    "unresolvable Git blob reference `{dataref}`"
                )))
            }
        }
    }

    async fn build_leaf_entry(
        &self,
        path: CanonicalPath,
        mode: FileMode,
        stored: &StoredBlob,
    ) -> Result<LeafEntry> {
        match mode {
            FileMode::Regular | FileMode::Executable => LeafEntry::new(
                path,
                mode,
                LeafKind::Blob {
                    id: stored.id,
                    size: stored.size,
                },
            )
            .map_err(GitBridgeError::from),
            FileMode::Symlink => {
                let target_bytes = match &stored.small_bytes {
                    Some(bytes) => bytes.clone(),
                    None => self.cas.get_blob(&stored.id).await?,
                };
                let target_str = std::str::from_utf8(&target_bytes).map_err(|err| {
                    GitBridgeError::Translation(format!(
                        "symlink `{path}` target is not valid UTF-8: {err}"
                    ))
                })?;
                validate_symlink_target(&path, target_str)?;
                LeafEntry::new(
                    path,
                    FileMode::Symlink,
                    LeafKind::Symlink { target: stored.id },
                )
                .map_err(GitBridgeError::from)
            }
            FileMode::Directory => Err(GitBridgeError::UnsupportedFileMode {
                mode: "040000".to_owned(),
                path: path.to_string(),
            }),
        }
    }

    async fn persist_blob(&self, bytes: &[u8], state: &mut ImportState<'_>) -> Result<StoredBlob> {
        let id = BlobId::hash_bytes(bytes);
        let size = u64::try_from(bytes.len())
            .map_err(|_| GitBridgeError::Translation("blob length exceeds u64::MAX".to_owned()))?;
        if state.seen_blobs.insert(id) {
            self.cas.put_blob(bytes).await?;
            state.blobs_stored += 1;
        }
        let small_bytes = (bytes.len() <= MAX_PATH_BYTES).then(|| bytes.to_vec());
        Ok(StoredBlob {
            id,
            size,
            small_bytes,
        })
    }

    async fn commit_imported_refs(
        &self,
        repo: &RepoId,
        refs: &BTreeMap<RefName, ChangesetId>,
        updated_at_ms: i64,
    ) -> Result<()> {
        for (ref_name, target_id) in refs {
            let current = self.metadata.get_ref(repo, ref_name).await?;
            let expected = current.as_ref().map(|record| record.target);
            if expected.as_ref() == Some(target_id) {
                continue;
            }
            let outcome = self
                .metadata
                .compare_and_swap_ref(repo, ref_name, expected.as_ref(), target_id, updated_at_ms)
                .await?;
            if let CasRefOutcome::Conflict { .. } = outcome {
                return Err(GitBridgeError::RefConflict {
                    ref_name: ref_name.to_string(),
                });
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct StoredBlob {
    id: BlobId,
    size: u64,
    small_bytes: Option<Vec<u8>>,
}

#[derive(Clone)]
struct ImportedCommit {
    id: ChangesetId,
    leaves: BTreeMap<CanonicalPath, LeafEntry>,
    snapshot: MerkleTreeSnapshot,
}

#[derive(Default)]
struct GitHeadInfo {
    symbolic_ref: Option<RefName>,
    head_oid: Option<String>,
}

struct ImportState<'a> {
    source_repo: Option<&'a Path>,
    seen_blobs: HashSet<BlobId>,
    seen_trees: HashSet<TreeId>,
    blobs_by_mark: HashMap<u64, StoredBlob>,
    blobs_by_oid: HashMap<String, StoredBlob>,
    commits_by_mark: HashMap<u64, Arc<ImportedCommit>>,
    commits_by_oid: HashMap<String, Arc<ImportedCommit>>,
    commits_by_ref: HashMap<RefName, Arc<ImportedCommit>>,
    reset_refs: HashSet<RefName>,
    ref_targets: BTreeMap<RefName, ChangesetId>,
    git_commit_map: BTreeMap<String, ChangesetId>,
    dvalin_commit_map: BTreeMap<ChangesetId, String>,
    last_changeset_id: Option<ChangesetId>,
    commits_imported: usize,
    blobs_stored: usize,
    trees_stored: usize,
}

impl<'a> ImportState<'a> {
    fn new(source_repo: Option<&'a Path>) -> Self {
        Self {
            source_repo,
            seen_blobs: HashSet::new(),
            seen_trees: HashSet::new(),
            blobs_by_mark: HashMap::new(),
            blobs_by_oid: HashMap::new(),
            commits_by_mark: HashMap::new(),
            commits_by_oid: HashMap::new(),
            commits_by_ref: HashMap::new(),
            reset_refs: HashSet::new(),
            ref_targets: BTreeMap::new(),
            git_commit_map: BTreeMap::new(),
            dvalin_commit_map: BTreeMap::new(),
            last_changeset_id: None,
            commits_imported: 0,
            blobs_stored: 0,
            trees_stored: 0,
        }
    }
}

struct CommitHeader {
    mark: Option<u64>,
    original_oid: Option<String>,
    author: Option<ParsedIdentity>,
    committer: Option<ParsedIdentity>,
    message: String,
}

struct ParsedIdentity {
    actor: ActorId,
    timestamp_ms: i64,
}

struct ParsedCommitBody {
    from_refish: Option<String>,
    merge_refishes: Vec<String>,
    file_ops: Vec<ParsedFileOp>,
    has_deleteall: bool,
}

enum BlobSource {
    Stored(StoredBlob),
    Ref(String),
}

enum ParsedFileOp {
    DeleteAll,
    Delete(CanonicalPath),
    Copy {
        src: CanonicalPath,
        dst: CanonicalPath,
    },
    Rename {
        src: CanonicalPath,
        dst: CanonicalPath,
    },
    Modify {
        mode: FileMode,
        blob: BlobSource,
        path: CanonicalPath,
    },
}

struct FastExportCursor<'a> {
    data: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> FastExportCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            line: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    const fn line(&self) -> usize {
        if self.line == 0 { 1 } else { self.line }
    }

    fn peek_byte(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn skip_blank_lines(&mut self) {
        while self.data.get(self.pos) == Some(&b'\n') {
            self.pos += 1;
            self.line += 1;
        }
    }

    fn consume_optional_lf(&mut self) {
        if self.data.get(self.pos) == Some(&b'\n') {
            self.pos += 1;
            self.line += 1;
        }
    }

    fn peek_line(&self) -> Result<Option<&'a str>> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let end = find_line_end(self.data, self.pos);
        let slice = &self.data[self.pos..end];
        let text = std::str::from_utf8(slice).map_err(|err| GitBridgeError::FastExportParse {
            line: self.line + 1,
            reason: format!("invalid UTF-8 line in fast-export stream: {err}"),
        })?;
        Ok(Some(text))
    }

    fn next_line_after_lf_is_commit_subcommand(&self) -> bool {
        let Some(&b'\n') = self.data.get(self.pos) else {
            return false;
        };
        let next_pos = self.pos + 1;
        if next_pos >= self.data.len() {
            return false;
        }
        let end = find_line_end(self.data, next_pos);
        std::str::from_utf8(&self.data[next_pos..end]).is_ok_and(is_commit_subcommand)
    }

    fn read_line(&mut self) -> Result<Option<&'a str>> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let start = self.pos;
        let end = find_line_end(self.data, start);
        self.line += 1;
        self.pos = if self.data.get(end) == Some(&b'\n') {
            end + 1
        } else {
            end
        };
        let text = std::str::from_utf8(&self.data[start..end]).map_err(|err| {
            GitBridgeError::FastExportParse {
                line: self.line,
                reason: format!("invalid UTF-8 line in fast-export stream: {err}"),
            }
        })?;
        Ok(Some(text))
    }

    fn read_required_line(&mut self, context: &str) -> Result<&'a str> {
        self.read_line()?
            .ok_or_else(|| GitBridgeError::FastExportParse {
                line: self.line(),
                reason: format!("unexpected EOF: {context}"),
            })
    }

    fn read_exact_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| GitBridgeError::FastExportParse {
                line: self.line(),
                reason: "data payload length overflow".to_owned(),
            })?;
        let slice =
            self.data
                .get(self.pos..end)
                .ok_or_else(|| GitBridgeError::FastExportParse {
                    line: self.line(),
                    reason: format!(
                        "truncated data payload: expected {len} bytes, {} remaining",
                        self.data.len().saturating_sub(self.pos)
                    ),
                })?;
        self.line += slice
            .iter()
            .fold(0usize, |acc, &b| acc + usize::from(b == b'\n'));
        self.pos = end;
        Ok(slice)
    }
}

fn find_line_end(data: &[u8], start: usize) -> usize {
    let mut idx = start;
    while idx < data.len() && data[idx] != b'\n' {
        idx += 1;
    }
    idx
}

fn is_commit_subcommand(line: &str) -> bool {
    line == "deleteall"
        || line.starts_with("from ")
        || line.starts_with("merge ")
        || line.starts_with("M ")
        || line.starts_with("D ")
        || line.starts_with("C ")
        || line.starts_with("R ")
        || line.starts_with("N ")
}

fn is_ignorable_directive(line: &str) -> bool {
    line == "checkpoint"
        || line.starts_with("progress ")
        || line.starts_with("feature ")
        || line.starts_with("option ")
}

fn validate_import_config(config: &GitImportConfig) -> Result<()> {
    for r in &config.refs {
        if r.trim().is_empty() {
            return Err(GitBridgeError::InvalidConfig(
                "import ref entry must not be empty".to_owned(),
            ));
        }
        if r.starts_with('-') {
            return Err(GitBridgeError::InvalidConfig(format!(
                "import ref entry `{r}` must not start with `-`"
            )));
        }
    }
    Ok(())
}

async fn run_git_fast_export(config: &GitImportConfig) -> Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(&config.source_repo);
    cmd.args([
        "-c",
        "core.quotepath=false",
        "fast-export",
        "--show-original-ids",
        "--date-order",
        "--signed-tags=strip",
        "--signed-commits=strip",
        "--tag-of-filtered-object=drop",
        "--reencode=yes",
    ]);
    if config.full_tree {
        cmd.arg("--full-tree");
    }
    if let Some(limit) = config.max_commits {
        cmd.arg(format!("-n{limit}"));
    }
    if config.refs.is_empty() {
        cmd.arg("--all");
    } else {
        for r in &config.refs {
            cmd.arg(r);
        }
    }

    let output = cmd.output().await?;
    if !output.status.success() {
        return Err(GitBridgeError::GitCommand {
            command: "git fast-export".to_owned(),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(output.stdout)
}

async fn resolve_git_head_info(source_repo: &Path) -> GitHeadInfo {
    let sym = Command::new("git")
        .arg("-C")
        .arg(source_repo)
        .args(["symbolic-ref", "-q", "HEAD"])
        .output()
        .await
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            RefName::parse(&text).ok()
        });

    let oid = Command::new("git")
        .arg("-C")
        .arg(source_repo)
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .output()
        .await
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|s| !s.is_empty());

    GitHeadInfo {
        symbolic_ref: sym,
        head_oid: oid,
    }
}

async fn read_git_blob_fallback(source_repo: &Path, oid: &str) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(source_repo)
        .args(["cat-file", "blob", oid])
        .output()
        .await?;
    if !output.status.success() {
        return Err(GitBridgeError::GitCommand {
            command: format!("git cat-file blob {oid}"),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(output.stdout)
}

fn parse_commit_header(cursor: &mut FastExportCursor<'_>) -> Result<CommitHeader> {
    let mut mark: Option<u64> = None;
    let mut original_oid: Option<String> = None;
    let mut author: Option<ParsedIdentity> = None;
    let mut committer: Option<ParsedIdentity> = None;

    loop {
        let line = cursor.read_required_line("expected commit header or data")?;
        if let Some(mark_raw) = line.strip_prefix("mark :") {
            mark = Some(parse_mark_number(mark_raw, cursor.line())?);
        } else if let Some(oid_raw) = line.strip_prefix("original-oid ") {
            original_oid = Some(oid_raw.trim().to_owned());
        } else if let Some(author_raw) = line.strip_prefix("author ") {
            author = Some(parse_git_identity(author_raw, cursor.line())?);
        } else if let Some(committer_raw) = line.strip_prefix("committer ") {
            committer = Some(parse_git_identity(committer_raw, cursor.line())?);
        } else if line.starts_with("encoding ") {
        } else if line.starts_with("gpgsig ") {
            let sig_data = cursor.read_required_line("expected `data <N>` after gpgsig")?;
            let len_raw =
                sig_data
                    .strip_prefix("data ")
                    .ok_or_else(|| GitBridgeError::FastExportParse {
                        line: cursor.line(),
                        reason: format!("expected `data <N>` after gpgsig, got `{sig_data}`"),
                    })?;
            let byte_len = parse_data_len(len_raw, cursor.line())?;
            let _ = cursor.read_exact_bytes(byte_len)?;
            cursor.consume_optional_lf();
        } else if let Some(len_raw) = line.strip_prefix("data ") {
            let byte_len = parse_data_len(len_raw, cursor.line())?;
            let raw_msg = cursor.read_exact_bytes(byte_len)?;
            let message = String::from_utf8_lossy(raw_msg).into_owned();
            return Ok(CommitHeader {
                mark,
                original_oid,
                author,
                committer,
                message,
            });
        } else {
            return Err(GitBridgeError::FastExportParse {
                line: cursor.line(),
                reason: format!("unexpected directive inside commit header: `{line}`"),
            });
        }
    }
}

fn parse_reset(
    cursor: &mut FastExportCursor<'_>,
    ref_raw: &str,
    state: &mut ImportState<'_>,
) -> Result<()> {
    let ref_name = RefName::parse(ref_raw.trim())?;
    let mut from_refish: Option<String> = None;

    if let Some(peek) = cursor.peek_line()?
        && let Some(refish) = peek.strip_prefix("from ")
    {
        let _ = cursor.read_line()?;
        from_refish = Some(refish.trim().to_owned());
    }

    if let Some(refish) = from_refish {
        let target = lookup_commit(&refish, state, cursor.line())?.clone();
        state.ref_targets.insert(ref_name.clone(), target.id);
        state.commits_by_ref.insert(ref_name.clone(), target);
        state.reset_refs.remove(&ref_name);
    } else {
        state.commits_by_ref.remove(&ref_name);
        state.ref_targets.remove(&ref_name);
        state.reset_refs.insert(ref_name);
    }
    Ok(())
}

fn parse_tag(
    cursor: &mut FastExportCursor<'_>,
    tag_raw: &str,
    state: &mut ImportState<'_>,
) -> Result<()> {
    let trimmed = tag_raw.trim();
    let tag_ref_str = if trimmed.starts_with("refs/") {
        trimmed.to_owned()
    } else {
        format!("refs/tags/{trimmed}")
    };
    let mut from_refish: Option<String> = None;

    loop {
        let line = cursor.read_required_line("expected tag header or data")?;
        if let Some(refish) = line.strip_prefix("from ") {
            from_refish = Some(refish.trim().to_owned());
        } else if let Some(len_raw) = line.strip_prefix("data ") {
            let byte_len = parse_data_len(len_raw, cursor.line())?;
            let _ = cursor.read_exact_bytes(byte_len)?;
            cursor.consume_optional_lf();
            break;
        } else if !(line.starts_with("mark :")
            || line.starts_with("original-oid ")
            || line.starts_with("tagger "))
        {
            return Err(GitBridgeError::FastExportParse {
                line: cursor.line(),
                reason: format!("unexpected directive inside tag: `{line}`"),
            });
        }
    }

    if let Some(refish) = from_refish
        && let Ok(target) = lookup_commit(&refish, state, cursor.line())
        && let Ok(tag_ref) = RefName::parse(&tag_ref_str)
    {
        state.ref_targets.insert(tag_ref, target.id);
    }
    Ok(())
}

fn resolve_commit_parents(
    ref_name: &RefName,
    from_refish: Option<&str>,
    merge_refishes: &[String],
    has_deleteall: bool,
    state: &ImportState<'_>,
    line: usize,
) -> Result<(Vec<ChangesetId>, Option<Arc<ImportedCommit>>)> {
    let primary_parent = if let Some(refish) = from_refish {
        Some(Arc::clone(lookup_commit(refish, state, line)?))
    } else if !has_deleteall && !state.reset_refs.contains(ref_name) {
        state.commits_by_ref.get(ref_name).map(Arc::clone)
    } else {
        None
    };

    let mut parents = Vec::new();
    if let Some(ref parent) = primary_parent {
        parents.push(parent.id);
    }
    for merge_refish in merge_refishes {
        let merge_parent = lookup_commit(merge_refish, state, line)?;
        parents.push(merge_parent.id);
    }

    Ok((parents, primary_parent))
}

fn lookup_commit<'b>(
    refish: &str,
    state: &'b ImportState<'_>,
    line: usize,
) -> Result<&'b Arc<ImportedCommit>> {
    if let Some(mark_raw) = refish.strip_prefix(':') {
        let mark_id = parse_mark_number(mark_raw, line)?;
        return state.commits_by_mark.get(&mark_id).ok_or_else(|| {
            GitBridgeError::FastExportParse {
                line,
                reason: format!("unknown commit mark `:{mark_id}`"),
            }
        });
    }

    if let Some(commit) = state.commits_by_oid.get(refish) {
        return Ok(commit);
    }

    if let Ok(ref_name) = RefName::parse(refish)
        && let Some(commit) = state.commits_by_ref.get(&ref_name)
    {
        return Ok(commit);
    }

    Err(GitBridgeError::FastExportParse {
        line,
        reason: format!("unresolvable parent commit reference `{refish}`"),
    })
}

fn build_imported_changeset(
    repo: &RepoId,
    header: &CommitHeader,
    parents: Vec<ChangesetId>,
    snapshot: &MerkleTreeSnapshot,
    deltas: Vec<dvalin_core::PathDelta>,
) -> Result<Changeset> {
    let primary_identity = header
        .author
        .as_ref()
        .or(header.committer.as_ref())
        .ok_or_else(|| {
            GitBridgeError::Translation("git commit missing both author and committer".to_owned())
        })?;

    let mut metadata = BTreeMap::new();
    if let Some(oid) = &header.original_oid {
        metadata.insert("git.commit".to_owned(), oid.clone());
    }
    if let Some(committer) = &header.committer {
        metadata.insert("git.committer".to_owned(), committer.actor.to_string());
        if committer.timestamp_ms != primary_identity.timestamp_ms {
            metadata.insert(
                "git.committer_timestamp_ms".to_owned(),
                committer.timestamp_ms.to_string(),
            );
        }
    }

    Changeset::from_body(ChangesetBody {
        repo: repo.clone(),
        parents,
        tree: snapshot.root,
        author: primary_identity.actor.clone(),
        timestamp_ms: primary_identity.timestamp_ms,
        message: header.message.clone(),
        deltas,
        metadata,
    })
    .map_err(GitBridgeError::from)
}

fn record_imported_commit(
    state: &mut ImportState<'_>,
    ref_name: RefName,
    mark: Option<u64>,
    original_oid: Option<String>,
    changeset_id: ChangesetId,
    leaves: BTreeMap<CanonicalPath, LeafEntry>,
    snapshot: MerkleTreeSnapshot,
) {
    let imported = Arc::new(ImportedCommit {
        id: changeset_id,
        leaves,
        snapshot,
    });

    if let Some(mark_id) = mark {
        state.commits_by_mark.insert(mark_id, Arc::clone(&imported));
    }
    if let Some(oid) = original_oid {
        state.git_commit_map.insert(oid.clone(), changeset_id);
        state.dvalin_commit_map.insert(changeset_id, oid.clone());
        state.commits_by_oid.insert(oid, Arc::clone(&imported));
    }

    state.reset_refs.remove(&ref_name);
    state.ref_targets.insert(ref_name.clone(), changeset_id);
    state.commits_by_ref.insert(ref_name, imported);
    state.last_changeset_id = Some(changeset_id);
    state.commits_imported += 1;
}

fn resolve_report_head(state: &ImportState<'_>, git_head: &GitHeadInfo) -> Option<ChangesetId> {
    if let Some(ref sym_ref) = git_head.symbolic_ref
        && let Some(&cs_id) = state.ref_targets.get(sym_ref)
    {
        return Some(cs_id);
    }
    if let Some(ref head_oid) = git_head.head_oid
        && let Some(&cs_id) = state.git_commit_map.get(head_oid)
    {
        return Some(cs_id);
    }
    for candidate in ["refs/heads/main", "refs/heads/master"] {
        if let Ok(ref_name) = RefName::parse(candidate)
            && let Some(&cs_id) = state.ref_targets.get(&ref_name)
        {
            return Some(cs_id);
        }
    }
    state.last_changeset_id
}

fn apply_copy_or_rename(
    leaves: &mut BTreeMap<CanonicalPath, LeafEntry>,
    src: &CanonicalPath,
    dst: &CanonicalPath,
    remove_src: bool,
) -> Result<()> {
    if let Some(entry) = leaves.get(src).cloned() {
        if remove_src {
            leaves.remove(src);
        }
        clear_conflicting_paths(leaves, dst);
        let moved = LeafEntry::new(dst.clone(), entry.mode, entry.kind)?;
        leaves.insert(dst.clone(), moved);
        return Ok(());
    }

    let matching: Vec<(CanonicalPath, LeafEntry)> = leaves
        .iter()
        .filter(|(p, _)| p.starts_with_prefix(src))
        .map(|(p, e)| (p.clone(), e.clone()))
        .collect();

    if matching.is_empty() {
        return Err(GitBridgeError::Translation(format!(
            "missing source path `{src}` for copy/rename to `{dst}`"
        )));
    }

    let src_prefix = format!("{src}/");
    for (old_path, entry) in matching {
        let Some(rel) = old_path.as_str().strip_prefix(&src_prefix) else {
            continue;
        };
        if remove_src {
            leaves.remove(&old_path);
        }
        let new_path = CanonicalPath::parse(&format!("{dst}/{rel}"))?;
        clear_conflicting_paths(leaves, &new_path);
        let moved = LeafEntry::new(new_path.clone(), entry.mode, entry.kind)?;
        leaves.insert(new_path, moved);
    }
    Ok(())
}

fn clear_conflicting_paths(leaves: &mut BTreeMap<CanonicalPath, LeafEntry>, path: &CanonicalPath) {
    leaves.retain(|existing, _| {
        if existing == path {
            return true;
        }
        !existing.starts_with_prefix(path) && !path.starts_with_prefix(existing)
    });
}

fn parse_mark_number(raw: &str, line: usize) -> Result<u64> {
    raw.trim()
        .parse::<u64>()
        .map_err(|err| GitBridgeError::FastExportParse {
            line,
            reason: format!("invalid mark number `{raw}`: {err}"),
        })
}

fn parse_data_len(raw: &str, line: usize) -> Result<usize> {
    raw.trim()
        .parse::<usize>()
        .map_err(|err| GitBridgeError::FastExportParse {
            line,
            reason: format!("invalid `data` byte length `{raw}`: {err}"),
        })
}

fn parse_git_file_mode(mode_raw: &str, path: &CanonicalPath) -> Result<FileMode> {
    match mode_raw.trim() {
        "100644" | "644" => Ok(FileMode::Regular),
        "100755" | "755" => Ok(FileMode::Executable),
        "120000" => Ok(FileMode::Symlink),
        other => Err(GitBridgeError::UnsupportedFileMode {
            mode: other.to_owned(),
            path: path.to_string(),
        }),
    }
}

fn parse_git_identity(raw: &str, line: usize) -> Result<ParsedIdentity> {
    let trimmed = raw.trim_end();
    let (before_tz, _tz) =
        trimmed
            .rsplit_once(' ')
            .ok_or_else(|| GitBridgeError::FastExportParse {
                line,
                reason: format!("missing timezone in git identity `{raw}`"),
            })?;
    let (ident_raw, secs_raw) =
        before_tz
            .rsplit_once(' ')
            .ok_or_else(|| GitBridgeError::FastExportParse {
                line,
                reason: format!("missing timestamp in git identity `{raw}`"),
            })?;

    let secs = secs_raw
        .parse::<i64>()
        .map_err(|err| GitBridgeError::FastExportParse {
            line,
            reason: format!("invalid unix timestamp `{secs_raw}`: {err}"),
        })?;

    let actor = normalize_git_actor(ident_raw)?;
    Ok(ParsedIdentity {
        actor,
        timestamp_ms: secs.saturating_mul(1_000),
    })
}

fn normalize_git_actor(raw: &str) -> Result<ActorId> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|ch| {
            let byte_val = *ch as u32;
            byte_val >= 0x20 && byte_val != 0x7f
        })
        .collect();

    let candidate = if cleaned.is_empty() {
        "git:unknown".to_owned()
    } else if cleaned.len() > MAX_ACTOR_ID_BYTES {
        truncate_utf8_to_bytes(&cleaned, MAX_ACTOR_ID_BYTES)
            .trim()
            .to_owned()
    } else {
        cleaned
    };

    let final_str = if candidate.is_empty() {
        "git:unknown"
    } else {
        candidate.as_str()
    };

    ActorId::parse(final_str).map_err(GitBridgeError::from)
}

fn truncate_utf8_to_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn parse_canonical_path_only(raw: &str, line: usize) -> Result<CanonicalPath> {
    let (decoded, rest) = parse_fast_path_token(raw, line)?;
    if !rest.trim().is_empty() {
        return Err(GitBridgeError::FastExportParse {
            line,
            reason: format!("unexpected trailing path tokens `{rest}`"),
        });
    }
    CanonicalPath::parse(&decoded).map_err(GitBridgeError::from)
}

fn parse_two_canonical_paths(raw: &str, line: usize) -> Result<(CanonicalPath, CanonicalPath)> {
    let trimmed = raw.trim_start();
    let (src_str, rest) = if trimmed.starts_with('"') {
        parse_fast_path_token(trimmed, line)?
    } else {
        trimmed
            .split_once(' ')
            .map(|(a, b)| (a.to_owned(), b))
            .ok_or_else(|| GitBridgeError::FastExportParse {
                line,
                reason: format!("expected `<src> <dst>` path pair, got `{raw}`"),
            })?
    };
    let dst = parse_canonical_path_only(rest.trim_start(), line)?;
    let src = CanonicalPath::parse(&src_str)?;
    Ok((src, dst))
}

fn parse_fast_path_token(raw: &str, line: usize) -> Result<(String, &str)> {
    let trimmed = raw.trim_start();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        unquote_c_path(after_quote, line)
    } else {
        Ok((trimmed.to_owned(), ""))
    }
}

fn unquote_c_path(after_open_quote: &str, line: usize) -> Result<(String, &str)> {
    let bytes = after_open_quote.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;

    while idx < bytes.len() {
        let byte = bytes[idx];
        if byte == b'"' {
            let text = String::from_utf8(out).map_err(|err| GitBridgeError::FastExportParse {
                line,
                reason: format!("non-UTF-8 C-quoted path: {err}"),
            })?;
            return Ok((text, &after_open_quote[idx + 1..]));
        }
        if byte == b'\\' {
            idx += 1;
            let esc = *bytes
                .get(idx)
                .ok_or_else(|| GitBridgeError::FastExportParse {
                    line,
                    reason: "dangling escape inside C-quoted path".to_owned(),
                })?;
            match esc {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b't' => out.push(b'\t'),
                b'n' => out.push(b'\n'),
                b'v' => out.push(0x0b),
                b'f' => out.push(0x0c),
                b'r' => out.push(b'\r'),
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'0'..=b'7' => {
                    let b1 =
                        *bytes
                            .get(idx + 1)
                            .ok_or_else(|| GitBridgeError::FastExportParse {
                                line,
                                reason: "truncated octal escape in path".to_owned(),
                            })?;
                    let b2 =
                        *bytes
                            .get(idx + 2)
                            .ok_or_else(|| GitBridgeError::FastExportParse {
                                line,
                                reason: "truncated octal escape in path".to_owned(),
                            })?;
                    if !(b'0'..=b'7').contains(&b1) || !(b'0'..=b'7').contains(&b2) {
                        return Err(GitBridgeError::FastExportParse {
                            line,
                            reason: "invalid octal escape in C-quoted path".to_owned(),
                        });
                    }
                    let val = ((esc - b'0') << 6) | ((b1 - b'0') << 3) | (b2 - b'0');
                    out.push(val);
                    idx += 2;
                }
                other => {
                    return Err(GitBridgeError::FastExportParse {
                        line,
                        reason: format!("unsupported escape `\\{}` in path", char::from(other)),
                    });
                }
            }
            idx += 1;
        } else {
            out.push(byte);
            idx += 1;
        }
    }

    Err(GitBridgeError::FastExportParse {
        line,
        reason: "unterminated C-quoted path".to_owned(),
    })
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_millis()).ok())
        .unwrap_or(0)
}
