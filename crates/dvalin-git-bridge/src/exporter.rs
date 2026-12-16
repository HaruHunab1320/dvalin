//! Dvalin-to-Git incremental mirror exporter and async background worker backed by `git fast-import`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dvalin_core::{
    BlobId, CanonicalPath, CasStore, Changeset, ChangesetId, EntryKind, FileMode, LeafEntry,
    LeafKind, MetadataStore, RefName, RefRecord, RepoId, StoredChangeset, Tree, TreeId,
    validate_symlink_target,
};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;

use crate::error::{GitBridgeError, Result};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Per-ref mirrored checkpoint stored inside [`MirrorWatermark`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirroredRef {
    /// Latest Dvalin [`ChangesetId`] mirrored for this ref.
    pub changeset_id: ChangesetId,
    /// Corresponding Git commit SHA-1/SHA-256 hex digest in the target Git repository.
    pub git_commit: String,
}

/// Persistent watermark tracking mirrored Dvalin commits and refs across incremental runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MirrorWatermark {
    /// Most recent Dvalin [`ChangesetId`] mirrored to Git (`None` before initial mirror).
    pub last_mirrored_changeset: Option<ChangesetId>,
    /// Mapping from [`RefName`] to its latest mirrored [`MirroredRef`].
    pub ref_map: BTreeMap<RefName, MirroredRef>,
    /// Cumulative map from mirrored Dvalin [`ChangesetId`]s to Git commit hex SHAs.
    pub exported_commits: BTreeMap<ChangesetId, String>,
    /// Unix epoch timestamp in milliseconds when this watermark was persisted.
    pub updated_at_ms: i64,
}

impl MirrorWatermark {
    /// Serializes this [`MirrorWatermark`] to formatted JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str("  \"last_mirrored_changeset\": ");
        match &self.last_mirrored_changeset {
            Some(id) => push_json_string(&mut out, &id.to_hex()),
            None => out.push_str("null"),
        }
        out.push_str(",\n  \"ref_map\": {");
        if !self.ref_map.is_empty() {
            out.push('\n');
            for (idx, (ref_name, entry)) in self.ref_map.iter().enumerate() {
                if idx > 0 {
                    out.push_str(",\n");
                }
                out.push_str("    ");
                push_json_string(&mut out, ref_name.as_str());
                out.push_str(": {\n      \"changeset_id\": ");
                push_json_string(&mut out, &entry.changeset_id.to_hex());
                out.push_str(",\n      \"git_commit\": ");
                push_json_string(&mut out, &entry.git_commit);
                out.push_str("\n    }");
            }
            out.push_str("\n  ");
        }
        out.push_str("},\n  \"exported_commits\": {");
        if !self.exported_commits.is_empty() {
            out.push('\n');
            for (idx, (cs_id, git_sha)) in self.exported_commits.iter().enumerate() {
                if idx > 0 {
                    out.push_str(",\n");
                }
                out.push_str("    ");
                push_json_string(&mut out, &cs_id.to_hex());
                out.push_str(": ");
                push_json_string(&mut out, git_sha);
            }
            out.push_str("\n  ");
        }
        out.push_str("},\n  \"updated_at_ms\": ");
        out.push_str(&self.updated_at_ms.to_string());
        out.push_str("\n}\n");
        out
    }

    /// Parses a [`MirrorWatermark`] from its JSON representation.
    ///
    /// # Errors
    ///
    /// Returns [`GitBridgeError::Watermark`] if `raw` is malformed JSON or contains invalid
    /// [`ChangesetId`] or [`RefName`] values.
    pub fn from_json_str(raw: &str, path_hint: &Path) -> Result<Self> {
        let mut parser = JsonParser::new(raw);
        let root = parser.parse_root(path_hint)?;
        let JsonValue::Object(obj) = root else {
            return Err(watermark_err(
                path_hint,
                "watermark JSON root must be an object",
            ));
        };

        let last_mirrored_changeset = match obj.get("last_mirrored_changeset") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(hex)) => Some(ChangesetId::from_hex(hex).map_err(|err| {
                watermark_err(path_hint, &format!("invalid changeset id `{hex}`: {err}"))
            })?),
            Some(_) => {
                return Err(watermark_err(
                    path_hint,
                    "`last_mirrored_changeset` must be a string or null",
                ));
            }
        };

        let ref_map = parse_ref_map(obj.get("ref_map"), path_hint)?;
        let exported_commits = parse_exported_commits(obj.get("exported_commits"), path_hint)?;

        let updated_at_ms = match obj.get("updated_at_ms") {
            None => 0,
            Some(JsonValue::Number(val)) => *val,
            Some(_) => {
                return Err(watermark_err(
                    path_hint,
                    "`updated_at_ms` must be an integer",
                ));
            }
        };

        Ok(Self {
            last_mirrored_changeset,
            ref_map,
            exported_commits,
            updated_at_ms,
        })
    }

    /// Loads a [`MirrorWatermark`] from `path`, returning `Ok(None)` if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`GitBridgeError::Watermark`] on I/O or JSON decoding errors.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        match fs::read_to_string(path) {
            Ok(raw) => Self::from_json_str(&raw, path).map(Some),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(watermark_err(path, &format!("failed to read file: {err}"))),
        }
    }

    /// Atomically persists this [`MirrorWatermark`] to `path` via temp file + `sync_all` + rename.
    ///
    /// # Errors
    ///
    /// Returns [`GitBridgeError::Watermark`] if directory creation, temp-file write, sync, or
    /// atomic rename fails.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|err| {
            watermark_err(path, &format!("failed to create parent directory: {err}"))
        })?;

        let file_stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("watermark.json");
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{file_stem}.tmp.{}.{seq}", std::process::id());
        let tmp_path = parent.join(tmp_name);

        let payload = self.to_json_string();
        let write_result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(payload.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(watermark_err(
                path,
                &format!("failed atomic watermark write: {err}"),
            ));
        }

        Ok(())
    }
}

/// Configuration for exporting Dvalin history to Git via [`GitMirrorExporter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitMirrorConfig {
    /// Source Dvalin repository identifier.
    pub repo: RepoId,
    /// Target local Git repository path (bare or working tree).
    pub target_git_repo: PathBuf,
    /// Path to the persistent JSON [`MirrorWatermark`] file.
    pub watermark_path: PathBuf,
    /// Specific Dvalin refs to mirror (empty mirrors all refs in `MetadataStore`).
    pub refs: Vec<RefName>,
    /// Optional Git remote name, URL, or local bare repository path to `git push` after export.
    pub remote: Option<String>,
    /// Whether to initialize `target_git_repo` with `git init --bare -b main` if absent.
    pub init_if_missing: bool,
    /// Whether non-fast-forward updates pass `--force` to `git fast-import` and `git push`.
    pub allow_non_fast_forward: bool,
}

impl GitMirrorConfig {
    /// Creates a [`GitMirrorConfig`] with `init_if_missing = true` and fast-forward enforcement.
    #[must_use]
    pub fn new(
        repo: RepoId,
        target_git_repo: impl Into<PathBuf>,
        watermark_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            repo,
            target_git_repo: target_git_repo.into(),
            watermark_path: watermark_path.into(),
            refs: Vec::new(),
            remote: None,
            init_if_missing: true,
            allow_non_fast_forward: false,
        }
    }

    /// Restricts mirroring to the given Dvalin [`RefName`] list.
    #[must_use]
    pub fn with_refs(mut self, refs: Vec<RefName>) -> Self {
        self.refs = refs;
        self
    }

    /// Configures an optional remote path or URL to `git push` after `fast-import`.
    #[must_use]
    pub fn with_remote(mut self, remote: Option<String>) -> Self {
        self.remote = remote;
        self
    }

    /// Controls whether `target_git_repo` is created with `git init --bare` when missing.
    #[must_use]
    pub const fn with_init_if_missing(mut self, init_if_missing: bool) -> Self {
        self.init_if_missing = init_if_missing;
        self
    }

    /// Controls whether `--force` is passed for non-fast-forward updates.
    #[must_use]
    pub const fn with_allow_non_fast_forward(mut self, allow: bool) -> Self {
        self.allow_non_fast_forward = allow;
        self
    }
}

/// Summary report returned by [`GitMirrorExporter::export`] and [`MirrorWorker::tick_once`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    /// Number of newly exported Dvalin changesets written to `git fast-import`.
    pub commits_exported: usize,
    /// Number of unique file or symlink blobs streamed to `git fast-import`.
    pub blobs_exported: usize,
    /// Target Git commit SHAs for each ref updated in this run.
    pub updated_refs: BTreeMap<RefName, String>,
    /// Whether changes were pushed to `config.remote`.
    pub pushed: bool,
    /// Latest [`MirrorWatermark`] state after the run completed.
    pub watermark: MirrorWatermark,
}

/// Incremental exporter mirroring landed Dvalin changesets into Git via `git fast-import`.
#[derive(Clone)]
pub struct GitMirrorExporter {
    cas: Arc<dyn CasStore>,
    metadata: Arc<dyn MetadataStore>,
}

impl std::fmt::Debug for GitMirrorExporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitMirrorExporter").finish_non_exhaustive()
    }
}

impl GitMirrorExporter {
    /// Constructs a [`GitMirrorExporter`] backed by `cas` and `metadata`.
    #[must_use]
    pub fn new(cas: Arc<dyn CasStore>, metadata: Arc<dyn MetadataStore>) -> Self {
        Self { cas, metadata }
    }

    /// Incrementally exports newly landed changesets since `config.watermark_path` into
    /// `config.target_git_repo` and optionally pushes to `config.remote`.
    ///
    /// # Errors
    ///
    /// Returns [`GitBridgeError::Watermark`] if loading or persisting the watermark fails,
    /// [`GitBridgeError::InvalidConfig`] if `target_git_repo` is missing with `init_if_missing = false`,
    /// [`GitBridgeError::MissingChangeset`] or [`GitBridgeError::CycleDetected`] on broken history,
    /// [`GitBridgeError::Core`] on CAS/Merkle/symlink validation failures, or
    /// [`GitBridgeError::GitCommand`] / [`GitBridgeError::FastImport`] on Git execution failures.
    pub async fn export(&self, config: &GitMirrorConfig) -> Result<ExportReport> {
        validate_mirror_config(config)?;

        let wm_path = config.watermark_path.clone();
        let mut watermark = tokio::task::spawn_blocking(move || MirrorWatermark::load(&wm_path))
            .await
            .map_err(|err| GitBridgeError::Worker(format!("watermark load task failed: {err}")))??
            .unwrap_or_default();

        ensure_target_git_repo(config).await?;
        let target_refs = self.resolve_target_refs(config).await?;
        if target_refs.is_empty() {
            return Ok(ExportReport {
                watermark,
                ..ExportReport::default()
            });
        }

        let refs_to_update =
            collect_refs_needing_update(&config.target_git_repo, &target_refs, &watermark).await;
        if refs_to_update.is_empty() {
            return Ok(ExportReport {
                watermark,
                ..ExportReport::default()
            });
        }

        let mut known_commits = build_known_commits_map(&watermark);
        seed_implicit_watermark_commit(
            &config.target_git_repo,
            &refs_to_update,
            &watermark,
            &mut known_commits,
        )
        .await;

        let pending = self
            .collect_unmirrored_changesets(
                &config.repo,
                &refs_to_update,
                &watermark,
                &known_commits,
            )
            .await?;
        let ordered = topological_order_changesets(&pending)?;

        let stream = self
            .build_fast_import_stream(&ordered, &refs_to_update, &known_commits)
            .await?;
        let marks_map = run_git_fast_import(
            &config.target_git_repo,
            &stream.bytes,
            config.allow_non_fast_forward,
        )
        .await?;

        let updated_refs = finalize_and_verify_git_refs(
            &config.target_git_repo,
            &ordered,
            &refs_to_update,
            &stream.commit_marks,
            &marks_map,
            &mut known_commits,
        )
        .await?;

        let pushed = push_if_configured(config, &updated_refs).await?;
        update_watermark(
            &mut watermark,
            &ordered,
            &refs_to_update,
            &updated_refs,
            &known_commits,
        );

        let wm_to_save = watermark.clone();
        let wm_save_path = config.watermark_path.clone();
        tokio::task::spawn_blocking(move || wm_to_save.save_atomic(&wm_save_path))
            .await
            .map_err(|err| {
                GitBridgeError::Worker(format!("watermark save task failed: {err}"))
            })??;

        Ok(ExportReport {
            commits_exported: ordered.len(),
            blobs_exported: stream.blobs_exported,
            updated_refs,
            pushed,
            watermark,
        })
    }

    async fn resolve_target_refs(&self, config: &GitMirrorConfig) -> Result<Vec<RefRecord>> {
        if config.refs.is_empty() {
            return self
                .metadata
                .list_refs(&config.repo)
                .await
                .map_err(GitBridgeError::from);
        }

        let mut records = Vec::with_capacity(config.refs.len());
        for ref_name in &config.refs {
            if let Some(rec) = self.metadata.get_ref(&config.repo, ref_name).await? {
                records.push(rec);
            }
        }
        Ok(records)
    }

    async fn collect_unmirrored_changesets(
        &self,
        repo: &RepoId,
        refs_to_update: &BTreeMap<RefName, ChangesetId>,
        watermark: &MirrorWatermark,
        known_commits: &HashMap<ChangesetId, String>,
    ) -> Result<HashMap<ChangesetId, StoredChangeset>> {
        let mut pending = HashMap::new();
        let mut stack: Vec<ChangesetId> = refs_to_update.values().copied().collect();

        while let Some(cs_id) = stack.pop() {
            if is_already_mirrored(cs_id, watermark, known_commits) || pending.contains_key(&cs_id)
            {
                continue;
            }
            let stored = self
                .metadata
                .get_changeset(repo, &cs_id)
                .await?
                .ok_or_else(|| GitBridgeError::MissingChangeset {
                    changeset_id: cs_id.to_hex(),
                })?;

            for parent in &stored.changeset.parents {
                if !is_already_mirrored(*parent, watermark, known_commits)
                    && !pending.contains_key(parent)
                {
                    stack.push(*parent);
                }
            }
            pending.insert(cs_id, stored);
        }

        Ok(pending)
    }

    async fn build_fast_import_stream(
        &self,
        ordered: &[StoredChangeset],
        refs_to_update: &BTreeMap<RefName, ChangesetId>,
        known_commits: &HashMap<ChangesetId, String>,
    ) -> Result<BuiltFastImportStream> {
        let ref_owners = compute_commit_ref_owners(ordered, refs_to_update);
        let mut out = Vec::with_capacity(4096);
        out.extend_from_slice(b"feature done\n");

        let mut next_mark: u64 = 1;
        let mut blob_marks: HashMap<BlobId, u64> = HashMap::new();
        let mut commit_marks: HashMap<ChangesetId, u64> = HashMap::new();
        let mut tree_cache: HashMap<TreeId, Tree> = HashMap::new();
        let mut current_git_ref_tips: HashMap<RefName, ChangesetId> = HashMap::new();

        for stored in ordered {
            let cs = &stored.changeset;
            let leaves = self.flatten_cas_tree(cs.tree, &mut tree_cache).await?;
            let leaf_marks = self
                .stream_missing_blobs(&leaves, &mut next_mark, &mut blob_marks, &mut out)
                .await?;

            let owner_ref = ref_owners
                .get(&cs.id)
                .ok_or_else(|| GitBridgeError::FastImport("missing owning ref".to_owned()))?;

            if cs.parents.is_empty() {
                out.extend_from_slice(format!("reset {owner_ref}\n\n").as_bytes());
            }

            let c_mark = next_mark;
            next_mark += 1;
            commit_marks.insert(cs.id, c_mark);

            write_commit_command(
                &mut out,
                owner_ref,
                c_mark,
                cs,
                &commit_marks,
                known_commits,
                &leaves,
                &leaf_marks,
            )?;
            current_git_ref_tips.insert(owner_ref.clone(), cs.id);
        }

        for (ref_name, target_id) in refs_to_update {
            if current_git_ref_tips.get(ref_name) != Some(target_id) {
                let target_refish =
                    resolve_export_refish(*target_id, &commit_marks, known_commits)?;
                out.extend_from_slice(
                    format!("reset {ref_name}\nfrom {target_refish}\n\n").as_bytes(),
                );
            }
        }

        out.extend_from_slice(b"done\n");
        Ok(BuiltFastImportStream {
            bytes: out,
            commit_marks,
            blobs_exported: blob_marks.len(),
        })
    }

    async fn flatten_cas_tree(
        &self,
        root: TreeId,
        tree_cache: &mut HashMap<TreeId, Tree>,
    ) -> Result<Vec<LeafEntry>> {
        let mut leaves = Vec::new();
        let mut stack: Vec<(TreeId, Option<CanonicalPath>, Vec<TreeId>)> =
            vec![(root, None, vec![root])];

        while let Some((tree_id, prefix, ancestors)) = stack.pop() {
            let tree = if let Some(cached) = tree_cache.get(&tree_id) {
                cached.clone()
            } else {
                let fetched = self.cas.get_tree(&tree_id).await?;
                tree_cache.insert(tree_id, fetched.clone());
                fetched
            };

            let entries: Vec<_> = tree.entries().collect();
            for entry in entries.into_iter().rev() {
                let child_path = match &prefix {
                    None => CanonicalPath::parse(&entry.name)?,
                    Some(parent) => parent.join_segment(&entry.name)?,
                };
                match entry.kind {
                    EntryKind::Blob { id, size } => {
                        leaves.push(LeafEntry::new(
                            child_path,
                            entry.mode,
                            LeafKind::Blob { id, size },
                        )?);
                    }
                    EntryKind::Symlink { target } => {
                        leaves.push(LeafEntry::new(
                            child_path,
                            FileMode::Symlink,
                            LeafKind::Symlink { target },
                        )?);
                    }
                    EntryKind::Tree { id } => {
                        if ancestors.contains(&id) {
                            return Err(GitBridgeError::Translation(format!(
                                "cycle detected in CAS Merkle tree at `{id}`"
                            )));
                        }
                        let mut next_anc = ancestors.clone();
                        next_anc.push(id);
                        stack.push((id, Some(child_path), next_anc));
                    }
                }
            }
        }

        leaves.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(leaves)
    }

    async fn stream_missing_blobs(
        &self,
        leaves: &[LeafEntry],
        next_mark: &mut u64,
        blob_marks: &mut HashMap<BlobId, u64>,
        out: &mut Vec<u8>,
    ) -> Result<Vec<(CanonicalPath, FileMode, u64)>> {
        let mut leaf_marks = Vec::with_capacity(leaves.len());

        for leaf in leaves {
            let blob_id = match leaf.kind {
                LeafKind::Blob { id, .. } => id,
                LeafKind::Symlink { target } => target,
            };

            let mark = if let Some(&existing) = blob_marks.get(&blob_id) {
                existing
            } else {
                let bytes = self.cas.get_blob(&blob_id).await?;
                if leaf.mode == FileMode::Symlink {
                    let target_str = std::str::from_utf8(&bytes).map_err(|err| {
                        GitBridgeError::Translation(format!(
                            "symlink `{}` target is not valid UTF-8: {err}",
                            leaf.path
                        ))
                    })?;
                    validate_symlink_target(&leaf.path, target_str)?;
                }
                let assigned = *next_mark;
                *next_mark += 1;
                blob_marks.insert(blob_id, assigned);

                out.extend_from_slice(
                    format!("blob\nmark :{assigned}\ndata {}\n", bytes.len()).as_bytes(),
                );
                out.extend_from_slice(&bytes);
                out.push(b'\n');
                assigned
            };

            leaf_marks.push((leaf.path.clone(), leaf.mode, mark));
        }

        Ok(leaf_marks)
    }
}

/// Configuration for the asynchronous [`MirrorWorker`] background poller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorWorkerConfig {
    /// Mirror export target and watermark settings.
    pub mirror: GitMirrorConfig,
    /// Polling interval between `MetadataStore::get_ref` checks.
    pub poll_interval: Duration,
}

impl MirrorWorkerConfig {
    /// Creates a [`MirrorWorkerConfig`] with `poll_interval` and `mirror` settings.
    #[must_use]
    pub const fn new(mirror: GitMirrorConfig, poll_interval: Duration) -> Self {
        Self {
            mirror,
            poll_interval,
        }
    }
}

/// Observable status snapshot emitted by [`MirrorWorker`] via `tokio::sync::watch`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MirrorWorkerStatus {
    /// Number of completed poll/mirror ticks.
    pub ticks_completed: u64,
    /// Cumulative number of Dvalin changesets mirrored across all ticks.
    pub total_commits_exported: usize,
    /// Latest persisted watermark observed after a tick, if any.
    pub last_watermark: Option<MirrorWatermark>,
    /// Error message from the most recent failed tick, cleared on the next successful tick.
    pub last_error: Option<String>,
}

struct MirrorWorkerCore {
    exporter: Arc<GitMirrorExporter>,
    config: MirrorWorkerConfig,
    tick_lock: AsyncMutex<()>,
    observed_refs: AsyncMutex<BTreeMap<RefName, ChangesetId>>,
    status_tx: watch::Sender<MirrorWorkerStatus>,
    shutdown_tx: watch::Sender<bool>,
}

impl MirrorWorkerCore {
    async fn tick_once_internal(&self) -> Result<ExportReport> {
        let _guard = self.tick_lock.lock().await;

        let report_result = self.run_poll_and_export().await;
        let current = self.status_tx.borrow().clone();
        let next = match &report_result {
            Ok(report) => MirrorWorkerStatus {
                ticks_completed: current.ticks_completed + 1,
                total_commits_exported: current.total_commits_exported + report.commits_exported,
                last_watermark: Some(report.watermark.clone()),
                last_error: None,
            },
            Err(err) => MirrorWorkerStatus {
                ticks_completed: current.ticks_completed + 1,
                total_commits_exported: current.total_commits_exported,
                last_watermark: current.last_watermark,
                last_error: Some(err.to_string()),
            },
        };
        let _ = self.status_tx.send(next);
        report_result
    }

    async fn run_poll_and_export(&self) -> Result<ExportReport> {
        let current_refs = self.poll_metadata_refs().await?;
        let wm_path = self.config.mirror.watermark_path.clone();
        let watermark = tokio::task::spawn_blocking(move || MirrorWatermark::load(&wm_path))
            .await
            .map_err(|err| GitBridgeError::Worker(format!("watermark load task failed: {err}")))??
            .unwrap_or_default();

        let all_match_watermark = !current_refs.is_empty()
            && current_refs.iter().all(|(name, cs_id)| {
                watermark
                    .ref_map
                    .get(name)
                    .is_some_and(|entry| entry.changeset_id == *cs_id)
            });
        let empty_and_unchanged = current_refs.is_empty() && watermark.ref_map.is_empty();

        if all_match_watermark || empty_and_unchanged {
            let cached = self.observed_refs.lock().await;
            if *cached == current_refs {
                return Ok(ExportReport {
                    watermark,
                    ..ExportReport::default()
                });
            }
        }

        let report = self.exporter.export(&self.config.mirror).await?;
        let mut cached = self.observed_refs.lock().await;
        *cached = current_refs;
        Ok(report)
    }

    async fn poll_metadata_refs(&self) -> Result<BTreeMap<RefName, ChangesetId>> {
        let mut map = BTreeMap::new();
        if self.config.mirror.refs.is_empty() {
            let records = self
                .exporter
                .metadata
                .list_refs(&self.config.mirror.repo)
                .await?;
            for rec in records {
                map.insert(rec.name, rec.target);
            }
        } else {
            for ref_name in &self.config.mirror.refs {
                if let Some(rec) = self
                    .exporter
                    .metadata
                    .get_ref(&self.config.mirror.repo, ref_name)
                    .await?
                {
                    map.insert(rec.name, rec.target);
                }
            }
        }
        Ok(map)
    }
}

/// Non-blocking asynchronous background worker that polls `MetadataStore::get_ref` and mirrors
/// newly landed Dvalin changesets to Git via [`GitMirrorExporter`].
pub struct MirrorWorker {
    core: Arc<MirrorWorkerCore>,
    status_rx: watch::Receiver<MirrorWorkerStatus>,
    task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for MirrorWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MirrorWorker")
            .field("status", &*self.status_rx.borrow())
            .field("running", &self.task.is_some())
            .finish_non_exhaustive()
    }
}

impl MirrorWorker {
    /// Creates an idle [`MirrorWorker`] that can be driven manually via [`Self::tick_once`].
    #[must_use]
    pub fn new(exporter: Arc<GitMirrorExporter>, config: MirrorWorkerConfig) -> Self {
        let (status_tx, status_rx) = watch::channel(MirrorWorkerStatus::default());
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let core = Arc::new(MirrorWorkerCore {
            exporter,
            config,
            tick_lock: AsyncMutex::new(()),
            observed_refs: AsyncMutex::new(BTreeMap::new()),
            status_tx,
            shutdown_tx,
        });
        Self {
            core,
            status_rx,
            task: None,
        }
    }

    /// Creates and spawns a background Tokio polling task that mirrors newly landed refs until
    /// [`Self::shutdown`] is called.
    #[must_use]
    pub fn spawn(exporter: Arc<GitMirrorExporter>, config: MirrorWorkerConfig) -> Self {
        let mut worker = Self::new(exporter, config);
        let core = Arc::clone(&worker.core);
        let mut shutdown_rx = worker.core.shutdown_tx.subscribe();

        let handle = tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let _ = core.tick_once_internal().await;

                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(core.config.poll_interval) => {}
                }
            }
        });

        worker.task = Some(handle);
        worker
    }

    /// Executes one serialized poll-and-mirror cycle against `MetadataStore`.
    ///
    /// # Errors
    ///
    /// Propagates any [`GitBridgeError`] produced by [`GitMirrorExporter::export`] or ref polling.
    pub async fn tick_once(&self) -> Result<ExportReport> {
        self.core.tick_once_internal().await
    }

    /// Returns a cloned [`watch::Receiver`] tracking live [`MirrorWorkerStatus`] updates.
    #[must_use]
    pub fn subscribe_status(&self) -> watch::Receiver<MirrorWorkerStatus> {
        self.status_rx.clone()
    }

    /// Returns the most recent [`MirrorWorkerStatus`] snapshot.
    #[must_use]
    pub fn status(&self) -> MirrorWorkerStatus {
        self.status_rx.borrow().clone()
    }

    /// Signals the background task to stop via `tokio::sync::watch` and awaits clean termination.
    ///
    /// # Errors
    ///
    /// Returns [`GitBridgeError::Worker`] if the background task panicked or failed to join.
    pub async fn shutdown(mut self) -> Result<()> {
        let _ = self.core.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.await.map_err(|err| {
                GitBridgeError::Worker(format!("mirror worker join failed: {err}"))
            })?;
        }
        Ok(())
    }
}

impl Drop for MirrorWorker {
    fn drop(&mut self) {
        let _ = self.core.shutdown_tx.send(true);
    }
}

struct BuiltFastImportStream {
    bytes: Vec<u8>,
    commit_marks: HashMap<ChangesetId, u64>,
    blobs_exported: usize,
}

fn validate_mirror_config(config: &GitMirrorConfig) -> Result<()> {
    if let Some(remote) = &config.remote
        && (remote.trim().is_empty() || remote.starts_with('-'))
    {
        return Err(GitBridgeError::InvalidConfig(format!(
            "invalid remote `{remote}`"
        )));
    }
    Ok(())
}

async fn ensure_target_git_repo(config: &GitMirrorConfig) -> Result<()> {
    if config.target_git_repo.exists() {
        return Ok(());
    }
    if !config.init_if_missing {
        return Err(GitBridgeError::InvalidConfig(format!(
            "target git repository `{}` does not exist",
            config.target_git_repo.display()
        )));
    }

    let target = config.target_git_repo.clone();
    tokio::task::spawn_blocking(move || fs::create_dir_all(&target))
        .await
        .map_err(|err| GitBridgeError::Worker(format!("create target repo dir failed: {err}")))??;

    let output = Command::new("git")
        .arg("init")
        .arg("--bare")
        .arg("-b")
        .arg("main")
        .arg(&config.target_git_repo)
        .output()
        .await?;
    if !output.status.success() {
        return Err(GitBridgeError::GitCommand {
            command: "git init --bare -b main".to_owned(),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(())
}

async fn collect_refs_needing_update(
    target_git_repo: &Path,
    target_refs: &[RefRecord],
    watermark: &MirrorWatermark,
) -> BTreeMap<RefName, ChangesetId> {
    let mut needing = BTreeMap::new();
    for rec in target_refs {
        let already_mirrored = match watermark.ref_map.get(&rec.name) {
            Some(entry) if entry.changeset_id == rec.target => {
                git_rev_parse(target_git_repo, rec.name.as_str())
                    .await
                    .is_some_and(|sha| sha == entry.git_commit)
            }
            _ => false,
        };
        if !already_mirrored {
            needing.insert(rec.name.clone(), rec.target);
        }
    }
    needing
}

fn build_known_commits_map(watermark: &MirrorWatermark) -> HashMap<ChangesetId, String> {
    let mut known =
        HashMap::with_capacity(watermark.exported_commits.len() + watermark.ref_map.len());
    for (cs_id, sha) in &watermark.exported_commits {
        known.insert(*cs_id, sha.clone());
    }
    for entry in watermark.ref_map.values() {
        known
            .entry(entry.changeset_id)
            .or_insert_with(|| entry.git_commit.clone());
    }
    known
}

async fn seed_implicit_watermark_commit(
    target_git_repo: &Path,
    refs_to_update: &BTreeMap<RefName, ChangesetId>,
    watermark: &MirrorWatermark,
    known_commits: &mut HashMap<ChangesetId, String>,
) {
    let Some(wm_id) = watermark.last_mirrored_changeset else {
        return;
    };
    if known_commits.contains_key(&wm_id) {
        return;
    }
    for ref_name in refs_to_update.keys() {
        if let Some(sha) = git_rev_parse(target_git_repo, ref_name.as_str()).await {
            known_commits.insert(wm_id, sha);
            return;
        }
    }
}

fn is_already_mirrored(
    cs_id: ChangesetId,
    watermark: &MirrorWatermark,
    known_commits: &HashMap<ChangesetId, String>,
) -> bool {
    known_commits.contains_key(&cs_id) || watermark.last_mirrored_changeset == Some(cs_id)
}

async fn git_rev_parse(repo: &Path, rev: &str) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", rev])
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!sha.is_empty()).then_some(sha)
}

fn topological_order_changesets(
    pending: &HashMap<ChangesetId, StoredChangeset>,
) -> Result<Vec<StoredChangeset>> {
    let mut in_degree: HashMap<ChangesetId, usize> = HashMap::with_capacity(pending.len());
    let mut children: HashMap<ChangesetId, Vec<ChangesetId>> =
        HashMap::with_capacity(pending.len());

    for (&cs_id, stored) in pending {
        let mut unique_parents = BTreeSet::new();
        for parent in &stored.changeset.parents {
            if pending.contains_key(parent) && unique_parents.insert(*parent) {
                children.entry(*parent).or_default().push(cs_id);
            }
        }
        in_degree.insert(cs_id, unique_parents.len());
    }

    let mut ready = BinaryHeap::new();
    for (&cs_id, &deg) in &in_degree {
        if deg == 0
            && let Some(stored) = pending.get(&cs_id)
        {
            ready.push(Reverse((stored.changeset.timestamp_ms, stored.seq, cs_id)));
        }
    }

    let mut ordered = Vec::with_capacity(pending.len());
    while let Some(Reverse((_, _, cs_id))) = ready.pop() {
        let Some(stored) = pending.get(&cs_id) else {
            continue;
        };
        ordered.push(stored.clone());

        if let Some(child_ids) = children.get(&cs_id) {
            for child_id in child_ids {
                if let Some(deg) = in_degree.get_mut(child_id) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0
                        && let Some(child_stored) = pending.get(child_id)
                    {
                        ready.push(Reverse((
                            child_stored.changeset.timestamp_ms,
                            child_stored.seq,
                            *child_id,
                        )));
                    }
                }
            }
        }
    }

    if ordered.len() != pending.len() {
        let cycle_id = in_degree
            .into_iter()
            .find(|(_, deg)| *deg > 0)
            .map_or_else(String::new, |(id, _)| id.to_hex());
        return Err(GitBridgeError::CycleDetected {
            changeset_id: cycle_id,
        });
    }

    Ok(ordered)
}

fn compute_commit_ref_owners(
    ordered: &[StoredChangeset],
    refs_to_update: &BTreeMap<RefName, ChangesetId>,
) -> HashMap<ChangesetId, RefName> {
    let by_id: HashMap<ChangesetId, &Changeset> = ordered
        .iter()
        .map(|s| (s.changeset.id, &s.changeset))
        .collect();
    let mut owners: HashMap<ChangesetId, RefName> = HashMap::with_capacity(ordered.len());

    for (ref_name, target_id) in refs_to_update {
        if by_id.contains_key(target_id) {
            owners.entry(*target_id).or_insert_with(|| ref_name.clone());
        }
    }

    for (ref_name, target_id) in refs_to_update {
        let mut stack = vec![*target_id];
        let mut visited = HashSet::new();
        while let Some(cs_id) = stack.pop() {
            if !visited.insert(cs_id) {
                continue;
            }
            let Some(cs) = by_id.get(&cs_id) else {
                continue;
            };
            owners.entry(cs_id).or_insert_with(|| ref_name.clone());
            for parent in &cs.parents {
                if by_id.contains_key(parent) {
                    stack.push(*parent);
                }
            }
        }
    }

    owners
}

fn resolve_export_refish(
    id: ChangesetId,
    commit_marks: &HashMap<ChangesetId, u64>,
    known_commits: &HashMap<ChangesetId, String>,
) -> Result<String> {
    if let Some(mark) = commit_marks.get(&id) {
        return Ok(format!(":{mark}"));
    }
    if let Some(sha) = known_commits.get(&id) {
        return Ok(sha.clone());
    }
    Err(GitBridgeError::FastImport(format!(
        "parent changeset `{id}` has no fast-import mark or known Git commit SHA"
    )))
}

#[allow(clippy::too_many_arguments)]
fn write_commit_command(
    out: &mut Vec<u8>,
    ref_name: &RefName,
    mark: u64,
    cs: &Changeset,
    commit_marks: &HashMap<ChangesetId, u64>,
    known_commits: &HashMap<ChangesetId, String>,
    _leaves: &[LeafEntry],
    leaf_marks: &[(CanonicalPath, FileMode, u64)],
) -> Result<()> {
    out.extend_from_slice(format!("commit {ref_name}\nmark :{mark}\n").as_bytes());

    let author_line = format_git_identity(cs.author.as_str(), cs.timestamp_ms);
    let committer_actor = cs
        .metadata
        .get("git.committer")
        .map_or(cs.author.as_str(), String::as_str);
    let committer_ts = cs
        .metadata
        .get("git.committer_timestamp_ms")
        .and_then(|raw| raw.parse::<i64>().ok())
        .unwrap_or(cs.timestamp_ms);
    let committer_line = format_git_identity(committer_actor, committer_ts);

    out.extend_from_slice(format!("author {author_line}\n").as_bytes());
    out.extend_from_slice(format!("committer {committer_line}\n").as_bytes());

    let msg_bytes = cs.message.as_bytes();
    out.extend_from_slice(format!("data {}\n", msg_bytes.len()).as_bytes());
    out.extend_from_slice(msg_bytes);
    out.push(b'\n');

    if let Some((first_parent, merge_parents)) = cs.parents.split_first() {
        let from_ref = resolve_export_refish(*first_parent, commit_marks, known_commits)?;
        out.extend_from_slice(format!("from {from_ref}\n").as_bytes());
        for parent in merge_parents {
            let merge_ref = resolve_export_refish(*parent, commit_marks, known_commits)?;
            out.extend_from_slice(format!("merge {merge_ref}\n").as_bytes());
        }
    }

    out.extend_from_slice(b"deleteall\n");
    for (path, mode, blob_mark) in leaf_marks {
        let git_mode = match mode {
            FileMode::Regular => "100644",
            FileMode::Executable => "100755",
            FileMode::Symlink => "120000",
            FileMode::Directory => {
                return Err(GitBridgeError::FastImport(format!(
                    "unexpected directory leaf `{path}`"
                )));
            }
        };
        let formatted_path = format_fast_import_path(path);
        out.extend_from_slice(format!("M {git_mode} :{blob_mark} {formatted_path}\n").as_bytes());
    }
    out.push(b'\n');
    Ok(())
}

fn format_git_identity(actor_raw: &str, timestamp_ms: i64) -> String {
    let secs = timestamp_ms.div_euclid(1_000).max(0);
    let trimmed = actor_raw.trim();

    let (name, email) = if let Some(open_idx) = trimmed.rfind('<')
        && let Some(rel_close) = trimmed[open_idx + 1..].find('>')
    {
        let raw_name = trimmed[..open_idx].trim();
        let raw_email = &trimmed[open_idx + 1..open_idx + 1 + rel_close];
        (sanitize_git_name(raw_name), sanitize_git_email(raw_email))
    } else if trimmed.contains('@') && !trimmed.contains(' ') {
        let clean_email = sanitize_git_email(trimmed);
        (sanitize_git_name(trimmed), clean_email)
    } else {
        let clean_name = sanitize_git_name(trimmed);
        let local_part: String = trimmed
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                    ch
                } else {
                    '-'
                }
            })
            .collect();
        let local = local_part.trim_matches('-');
        let email_local = if local.is_empty() { "dvalin" } else { local };
        (clean_name, format!("{email_local}@dvalin.local"))
    };

    if name.is_empty() {
        format!("<{email}> {secs} +0000")
    } else {
        format!("{name} <{email}> {secs} +0000")
    }
}

fn sanitize_git_name(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !matches!(ch, '<' | '>' | '\n' | '\r' | '\0'))
        .collect::<String>()
        .trim()
        .to_owned()
}

fn sanitize_git_email(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| !ch.is_whitespace() && !matches!(ch, '<' | '>' | '\0'))
        .collect();
    if cleaned.is_empty() {
        "dvalin@dvalin.local".to_owned()
    } else {
        cleaned
    }
}

fn format_fast_import_path(path: &CanonicalPath) -> String {
    let raw = path.as_str();
    if raw.starts_with('"') || raw.contains([' ', '"', '\\']) || !raw.is_ascii() {
        let mut quoted = String::with_capacity(raw.len() + 2);
        quoted.push('"');
        for ch in raw.chars() {
            match ch {
                '"' => quoted.push_str("\\\""),
                '\\' => quoted.push_str("\\\\"),
                _ => quoted.push(ch),
            }
        }
        quoted.push('"');
        quoted
    } else {
        raw.to_owned()
    }
}

async fn run_git_fast_import(
    target_git_repo: &Path,
    stream_bytes: &[u8],
    allow_non_fast_forward: bool,
) -> Result<HashMap<u64, String>> {
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let marks_path = std::env::temp_dir().join(format!(
        "dvalin-fast-import-marks-{}.{seq}.txt",
        std::process::id()
    ));

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(target_git_repo)
        .arg("fast-import")
        .arg("--quiet");
    if allow_non_fast_forward {
        cmd.arg("--force");
    }
    cmd.arg(format!("--export-marks={}", marks_path.display()));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let mut stdin = child.stdin.take().ok_or_else(|| {
        GitBridgeError::FastImport("failed to capture fast-import stdin".to_owned())
    })?;

    let payload = stream_bytes.to_vec();
    let write_fut = async move {
        stdin.write_all(&payload).await?;
        stdin.shutdown().await?;
        Ok::<(), std::io::Error>(())
    };
    let (write_res, output_res) = tokio::join!(write_fut, child.wait_with_output());

    let marks_content = fs::read_to_string(&marks_path);
    let _ = fs::remove_file(&marks_path);

    let output = output_res?;
    if !output.status.success() {
        return Err(GitBridgeError::GitCommand {
            command: "git fast-import".to_owned(),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    write_res?;

    let raw_marks = marks_content.map_err(|err| {
        GitBridgeError::FastImport(format!("failed to read exported marks file: {err}"))
    })?;
    parse_exported_marks(&raw_marks)
}

fn parse_exported_marks(raw: &str) -> Result<HashMap<u64, String>> {
    let mut marks = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix(':') else {
            return Err(GitBridgeError::FastImport(format!(
                "invalid mark line `{trimmed}`"
            )));
        };
        let (mark_raw, sha) = rest.split_once(' ').ok_or_else(|| {
            GitBridgeError::FastImport(format!("malformed mark line `{trimmed}`"))
        })?;
        let mark_id = mark_raw.parse::<u64>().map_err(|err| {
            GitBridgeError::FastImport(format!("invalid mark id `{mark_raw}`: {err}"))
        })?;
        marks.insert(mark_id, sha.trim().to_owned());
    }
    Ok(marks)
}

async fn finalize_and_verify_git_refs(
    target_git_repo: &Path,
    ordered: &[StoredChangeset],
    refs_to_update: &BTreeMap<RefName, ChangesetId>,
    commit_marks: &HashMap<ChangesetId, u64>,
    marks_map: &HashMap<u64, String>,
    known_commits: &mut HashMap<ChangesetId, String>,
) -> Result<BTreeMap<RefName, String>> {
    for stored in ordered {
        let cs_id = stored.changeset.id;
        let mark = commit_marks.get(&cs_id).ok_or_else(|| {
            GitBridgeError::FastImport(format!("missing mark for changeset `{cs_id}`"))
        })?;
        let sha = marks_map.get(mark).ok_or_else(|| {
            GitBridgeError::FastImport(format!("missing exported Git SHA for mark `:{mark}`"))
        })?;
        known_commits.insert(cs_id, sha.clone());
    }

    let mut updated_refs = BTreeMap::new();
    for (ref_name, target_id) in refs_to_update {
        let expected_sha = known_commits.get(target_id).ok_or_else(|| {
            GitBridgeError::FastImport(format!(
                "missing Git SHA for target changeset `{target_id}` on `{ref_name}`"
            ))
        })?;
        let observed_sha = git_rev_parse(target_git_repo, ref_name.as_str())
            .await
            .ok_or_else(|| {
                GitBridgeError::FastImport(format!(
                    "git ref `{ref_name}` was not updated after fast-import"
                ))
            })?;
        if observed_sha != *expected_sha {
            return Err(GitBridgeError::FastImport(format!(
                "git ref `{ref_name}` mismatch after fast-import: expected {expected_sha}, got {observed_sha}"
            )));
        }
        updated_refs.insert(ref_name.clone(), observed_sha);
    }

    Ok(updated_refs)
}

async fn push_if_configured(
    config: &GitMirrorConfig,
    updated_refs: &BTreeMap<RefName, String>,
) -> Result<bool> {
    let Some(remote) = &config.remote else {
        return Ok(false);
    };
    if updated_refs.is_empty() {
        return Ok(false);
    }

    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(&config.target_git_repo).arg("push");
    if config.allow_non_fast_forward {
        cmd.arg("--force");
    }
    cmd.arg(remote);
    for ref_name in updated_refs.keys() {
        cmd.arg(format!("{ref_name}:{ref_name}"));
    }

    let output = cmd.output().await?;
    if !output.status.success() {
        return Err(GitBridgeError::GitCommand {
            command: format!("git push {remote}"),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    verify_remote_refs(&config.target_git_repo, remote, updated_refs).await?;
    Ok(true)
}

async fn verify_remote_refs(
    repo: &Path,
    remote: &str,
    expected_refs: &BTreeMap<RefName, String>,
) -> Result<()> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo).arg("ls-remote").arg(remote);
    for ref_name in expected_refs.keys() {
        cmd.arg(ref_name.as_str());
    }
    let output = cmd.output().await?;
    if !output.status.success() {
        return Err(GitBridgeError::GitCommand {
            command: format!("git ls-remote {remote}"),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut observed: HashMap<String, String> = HashMap::new();
    for line in stdout.lines() {
        if let Some((sha, name)) = line.split_once('\t') {
            observed.insert(name.trim().to_owned(), sha.trim().to_owned());
        }
    }

    for (ref_name, expected_sha) in expected_refs {
        match observed.get(ref_name.as_str()) {
            Some(actual) if actual == expected_sha => {}
            Some(actual) => {
                return Err(GitBridgeError::FastImport(format!(
                    "remote ref `{ref_name}` mismatch after push: expected {expected_sha}, got {actual}"
                )));
            }
            None => {
                return Err(GitBridgeError::FastImport(format!(
                    "remote ref `{ref_name}` missing after push"
                )));
            }
        }
    }
    Ok(())
}

fn update_watermark(
    watermark: &mut MirrorWatermark,
    ordered: &[StoredChangeset],
    refs_to_update: &BTreeMap<RefName, ChangesetId>,
    updated_refs: &BTreeMap<RefName, String>,
    known_commits: &HashMap<ChangesetId, String>,
) {
    if let Some(last) = ordered.last() {
        watermark.last_mirrored_changeset = Some(last.changeset.id);
    } else if let Some(cs_id) = refs_to_update.values().next_back() {
        watermark.last_mirrored_changeset = Some(*cs_id);
    }
    for (ref_name, git_sha) in updated_refs {
        if let Some(cs_id) = refs_to_update.get(ref_name) {
            watermark.ref_map.insert(
                ref_name.clone(),
                MirroredRef {
                    changeset_id: *cs_id,
                    git_commit: git_sha.clone(),
                },
            );
        }
    }
    for (cs_id, git_sha) in known_commits {
        watermark.exported_commits.insert(*cs_id, git_sha.clone());
    }
    watermark.updated_at_ms = current_epoch_ms();
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_millis()).ok())
        .unwrap_or(0)
}

fn watermark_err(path: &Path, reason: &str) -> GitBridgeError {
    GitBridgeError::Watermark {
        path: path.display().to_string(),
        reason: reason.to_owned(),
    }
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn parse_ref_map(
    value: Option<&JsonValue>,
    path_hint: &Path,
) -> Result<BTreeMap<RefName, MirroredRef>> {
    let mut out = BTreeMap::new();
    let Some(val) = value else {
        return Ok(out);
    };
    let JsonValue::Object(entries) = val else {
        return Err(watermark_err(path_hint, "`ref_map` must be a JSON object"));
    };

    for (ref_str, entry_val) in entries {
        let ref_name = RefName::parse(ref_str)
            .map_err(|err| watermark_err(path_hint, &format!("invalid ref `{ref_str}`: {err}")))?;
        let JsonValue::Object(fields) = entry_val else {
            return Err(watermark_err(
                path_hint,
                "`ref_map` entry must be a JSON object",
            ));
        };
        let Some(JsonValue::String(cs_hex)) = fields.get("changeset_id") else {
            return Err(watermark_err(
                path_hint,
                "`ref_map` entry missing string `changeset_id`",
            ));
        };
        let Some(JsonValue::String(git_commit)) = fields.get("git_commit") else {
            return Err(watermark_err(
                path_hint,
                "`ref_map` entry missing string `git_commit`",
            ));
        };
        let changeset_id = ChangesetId::from_hex(cs_hex).map_err(|err| {
            watermark_err(
                path_hint,
                &format!("invalid changeset id `{cs_hex}`: {err}"),
            )
        })?;
        out.insert(
            ref_name,
            MirroredRef {
                changeset_id,
                git_commit: git_commit.clone(),
            },
        );
    }

    Ok(out)
}

fn parse_exported_commits(
    value: Option<&JsonValue>,
    path_hint: &Path,
) -> Result<BTreeMap<ChangesetId, String>> {
    let mut out = BTreeMap::new();
    let Some(val) = value else {
        return Ok(out);
    };
    let JsonValue::Object(entries) = val else {
        return Err(watermark_err(
            path_hint,
            "`exported_commits` must be a JSON object",
        ));
    };
    for (cs_hex, sha_val) in entries {
        let cs_id = ChangesetId::from_hex(cs_hex).map_err(|err| {
            watermark_err(
                path_hint,
                &format!("invalid changeset id `{cs_hex}`: {err}"),
            )
        })?;
        let JsonValue::String(git_sha) = sha_val else {
            return Err(watermark_err(
                path_hint,
                "`exported_commits` value must be a string",
            ));
        };
        out.insert(cs_id, git_sha.clone());
    }
    Ok(out)
}

enum JsonValue {
    Null,
    Bool,
    Number(i64),
    String(String),
    Array,
    Object(BTreeMap<String, Self>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn parse_root(&mut self, path_hint: &Path) -> Result<JsonValue> {
        let value = self.parse_value(path_hint)?;
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(watermark_err(path_hint, "trailing characters after JSON"));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self, path_hint: &Path) -> Result<u8> {
        let b = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| watermark_err(path_hint, "unexpected end of JSON"))?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_value(&mut self, path_hint: &Path) -> Result<JsonValue> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(path_hint),
            Some(b'[') => self.parse_array(path_hint),
            Some(b'"') => self.parse_string(path_hint).map(JsonValue::String),
            Some(b't') => self.expect_literal(b"true", JsonValue::Bool, path_hint),
            Some(b'f') => self.expect_literal(b"false", JsonValue::Bool, path_hint),
            Some(b'n') => self.expect_literal(b"null", JsonValue::Null, path_hint),
            Some(b'-' | b'0'..=b'9') => self.parse_i64(path_hint).map(JsonValue::Number),
            Some(other) => Err(watermark_err(
                path_hint,
                &format!("unexpected JSON token `{}`", char::from(other)),
            )),
            None => Err(watermark_err(path_hint, "unexpected end of JSON")),
        }
    }

    fn expect_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
        path_hint: &Path,
    ) -> Result<JsonValue> {
        let end = self.pos + expected.len();
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(value)
        } else {
            Err(watermark_err(path_hint, "invalid JSON literal"))
        }
    }

    fn parse_object(&mut self, path_hint: &Path) -> Result<JsonValue> {
        let _ = self.next_byte(path_hint)?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(watermark_err(path_hint, "expected string object key"));
            }
            let key = self.parse_string(path_hint)?;
            self.skip_ws();
            if self.next_byte(path_hint)? != b':' {
                return Err(watermark_err(path_hint, "expected `:` after object key"));
            }
            let val = self.parse_value(path_hint)?;
            map.insert(key, val);

            self.skip_ws();
            match self.next_byte(path_hint)? {
                b',' => {}
                b'}' => break,
                _ => {
                    return Err(watermark_err(
                        path_hint,
                        "expected `,` or `}` in JSON object",
                    ));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, path_hint: &Path) -> Result<JsonValue> {
        let _ = self.next_byte(path_hint)?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array);
        }
        loop {
            let _ = self.parse_value(path_hint)?;
            self.skip_ws();
            match self.next_byte(path_hint)? {
                b',' => {}
                b']' => break,
                _ => {
                    return Err(watermark_err(
                        path_hint,
                        "expected `,` or `]` in JSON array",
                    ));
                }
            }
        }
        Ok(JsonValue::Array)
    }

    fn parse_i64(&mut self, path_hint: &Path) -> Result<i64> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| watermark_err(path_hint, "invalid UTF-8 number"))?;
        slice
            .parse::<i64>()
            .map_err(|err| watermark_err(path_hint, &format!("invalid integer `{slice}`: {err}")))
    }

    fn parse_string(&mut self, path_hint: &Path) -> Result<String> {
        if self.next_byte(path_hint)? != b'"' {
            return Err(watermark_err(path_hint, "expected `\"` starting string"));
        }
        let mut out = String::new();
        loop {
            let b = self.next_byte(path_hint)?;
            match b {
                b'"' => return Ok(out),
                b'\\' => self.parse_escape(&mut out, path_hint)?,
                0x00..=0x1f => {
                    return Err(watermark_err(
                        path_hint,
                        "unescaped control character in JSON string",
                    ));
                }
                _ => {
                    self.pos -= 1;
                    let start = self.pos;
                    while let Some(&ch_byte) = self.bytes.get(self.pos) {
                        if ch_byte == b'"' || ch_byte == b'\\' || ch_byte < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| watermark_err(path_hint, "invalid UTF-8 in JSON string"))?;
                    out.push_str(chunk);
                }
            }
        }
    }

    fn parse_escape(&mut self, out: &mut String, path_hint: &Path) -> Result<()> {
        match self.next_byte(path_hint)? {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.parse_hex4(path_hint)?;
                let ch = if (0xD800..=0xDBFF).contains(&code) {
                    if self.next_byte(path_hint)? != b'\\' || self.next_byte(path_hint)? != b'u' {
                        return Err(watermark_err(path_hint, "incomplete UTF-16 surrogate pair"));
                    }
                    let low = self.parse_hex4(path_hint)?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(watermark_err(path_hint, "invalid UTF-16 low surrogate"));
                    }
                    let cp =
                        0x10000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                    char::from_u32(cp)
                        .ok_or_else(|| watermark_err(path_hint, "invalid unicode scalar value"))?
                } else {
                    char::from_u32(u32::from(code))
                        .ok_or_else(|| watermark_err(path_hint, "invalid unicode scalar value"))?
                };
                out.push(ch);
            }
            _ => return Err(watermark_err(path_hint, "invalid escape in JSON string")),
        }
        Ok(())
    }

    fn parse_hex4(&mut self, path_hint: &Path) -> Result<u16> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.next_byte(path_hint)?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(watermark_err(path_hint, "invalid hex digit in \\u escape")),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }
}
