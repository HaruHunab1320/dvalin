//! [`WorkspaceProvider`] implementation backed by shared CAS projections, OS Copy-on-Write
//! reflinks / `OverlayFS`, and `O(edited)` dirty status scanning.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use dvalin_core::{
    CanonicalPath, CasStore, ChangesetId, DirtyEntryKind, FileMode, MaterializeRequest, Result,
    TreeId, WorkspaceBackendKind, WorkspaceHandle, WorkspaceId, WorkspaceProvider, WorkspaceStatus,
};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use crate::cow::is_path_mounted_in_proc;
use crate::cow::{
    CowBackendPreference, clone_dir_cow_detailed, clone_entry_file, scan_overlay_upperdir,
};
#[cfg(target_os = "linux")]
use crate::cow::{OverlayLayout, mount_overlay, unmount_overlay};
use crate::error::WorkspaceError;
use crate::projection::{ProjectionCache, ProjectionManifest};
use crate::status::{
    BaselineEntry, BaselineIndex, DirtyJournal, FileDiffEntry, capture_baseline_from_dir,
    current_unix_ns, diff_workspace_files, extract_entry_stat, scan_dirty_entries,
};

static META_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Configuration for [`LocalWorkspaceProvider`].
///
/// # Examples
///
/// ```
/// use dvalin_workspace::{CowBackendPreference, LocalWorkspaceConfig, LocalWorkspaceProvider};
/// use dvalin_core::WorkspaceProvider;
///
/// let config = LocalWorkspaceConfig::new("/tmp/dvalin-cache", "/tmp/dvalin-ws")
///     .with_backend_preference(CowBackendPreference::FallbackCopy);
/// let provider = LocalWorkspaceProvider::new(config);
/// assert_eq!(provider.backend_kind(), dvalin_core::WorkspaceBackendKind::FallbackCopy);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalWorkspaceConfig {
    /// Directory hosting shared read-only-by-contract CAS tree projections.
    pub cache_root: PathBuf,
    /// Directory hosting materialized writable workspaces and `.dvalin-state` metadata.
    pub workspaces_root: PathBuf,
    /// Preferred Copy-on-Write cloning or overlay strategy.
    pub backend_preference: CowBackendPreference,
}

impl LocalWorkspaceConfig {
    /// Constructs a [`LocalWorkspaceConfig`] with [`CowBackendPreference::Auto`].
    #[must_use]
    pub fn new(cache_root: impl Into<PathBuf>, workspaces_root: impl Into<PathBuf>) -> Self {
        Self {
            cache_root: cache_root.into(),
            workspaces_root: workspaces_root.into(),
            backend_preference: CowBackendPreference::Auto,
        }
    }

    /// Sets the preferred Copy-on-Write backend strategy.
    #[must_use]
    pub const fn with_backend_preference(mut self, pref: CowBackendPreference) -> Self {
        self.backend_preference = pref;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WorkspaceRecord {
    workspace_id: WorkspaceId,
    base_changeset: ChangesetId,
    root_tree: TreeId,
    backend: WorkspaceBackendKind,
    root_path: PathBuf,
    overlay_dir: Option<PathBuf>,
    overlay_upperdir: Option<PathBuf>,
    #[serde(default)]
    sparse_prefixes: Vec<CanonicalPath>,
}

/// Local Copy-on-Write workspace materializer and `O(edited)` status scanner implementing
/// [`WorkspaceProvider`].
#[derive(Debug)]
pub struct LocalWorkspaceProvider {
    config: LocalWorkspaceConfig,
    state_root: PathBuf,
    projection_cache: ProjectionCache,
    baselines: RwLock<HashMap<WorkspaceId, Arc<BaselineIndex>>>,
    records: RwLock<HashMap<WorkspaceId, WorkspaceRecord>>,
    journals: RwLock<HashMap<WorkspaceId, DirtyJournal>>,
}

impl LocalWorkspaceProvider {
    /// Creates a new [`LocalWorkspaceProvider`] using `config`.
    #[must_use]
    pub fn new(config: LocalWorkspaceConfig) -> Self {
        let state_root = config.workspaces_root.join(".dvalin-state");
        let projection_cache = ProjectionCache::new(&config.cache_root);
        Self {
            config,
            state_root,
            projection_cache,
            baselines: RwLock::new(HashMap::new()),
            records: RwLock::new(HashMap::new()),
            journals: RwLock::new(HashMap::new()),
        }
    }

    /// Returns the provider configuration.
    #[must_use]
    pub const fn config(&self) -> &LocalWorkspaceConfig {
        &self.config
    }

    /// Returns the directory `<workspaces_root>/.dvalin-state` storing `.idx` baseline indexes.
    #[must_use]
    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    /// Returns the underlying shared CAS [`ProjectionCache`].
    #[must_use]
    pub const fn projection_cache(&self) -> &ProjectionCache {
        &self.projection_cache
    }

    /// Returns the baseline index path `<state_root>/<ws_id>.idx` for `workspace_id`.
    #[must_use]
    pub fn index_path(&self, workspace_id: &WorkspaceId) -> PathBuf {
        self.state_root.join(format!("{workspace_id}.idx"))
    }

    /// Returns the optional [`DirtyJournal`] associated with `workspace_id`, if active in memory.
    #[must_use]
    pub fn dirty_journal(&self, workspace_id: &WorkspaceId) -> Option<DirtyJournal> {
        self.journals
            .read()
            .ok()
            .and_then(|guard| guard.get(workspace_id).cloned())
    }

    /// Records an explicit agent edit in the in-memory [`DirtyJournal`] for `workspace_id`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::WorkspaceNotFound`] if `workspace_id` is unknown to this provider.
    pub fn record_edit(
        &self,
        workspace_id: &WorkspaceId,
        path: CanonicalPath,
        kind: DirtyEntryKind,
    ) -> std::result::Result<(), WorkspaceError> {
        if let Some(journal) = self.dirty_journal(workspace_id) {
            journal.record_edit(path, kind);
            return Ok(());
        }
        if self.index_path(workspace_id).is_file() || self.meta_path(workspace_id).is_file() {
            let journal = DirtyJournal::new();
            journal.record_edit(path, kind);
            self.insert_journal(workspace_id.clone(), journal);
            return Ok(());
        }
        Err(WorkspaceError::WorkspaceNotFound(workspace_id.to_string()))
    }

    /// Clears the in-memory [`DirtyJournal`] for `workspace_id`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::WorkspaceNotFound`] if `workspace_id` is unknown to this provider.
    pub fn clear_journal(
        &self,
        workspace_id: &WorkspaceId,
    ) -> std::result::Result<(), WorkspaceError> {
        if let Some(journal) = self.dirty_journal(workspace_id) {
            journal.clear();
            return Ok(());
        }
        if self.index_path(workspace_id).is_file() || self.meta_path(workspace_id).is_file() {
            self.insert_journal(workspace_id.clone(), DirtyJournal::new());
            return Ok(());
        }
        Err(WorkspaceError::WorkspaceNotFound(workspace_id.to_string()))
    }

    /// Returns a fast zero-walk [`WorkspaceStatus`] directly from the in-memory [`DirtyJournal`],
    /// falling back to disk scanning if the journal is absent or non-authoritative (e.g., after a
    /// provider restart).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::WorkspaceNotFound`] if no active workspace exists, or
    /// [`WorkspaceError::IoPath`] / [`WorkspaceError::ManifestCorrupted`] on fallback scan error.
    pub fn journal_status(
        &self,
        handle: &WorkspaceHandle,
    ) -> std::result::Result<WorkspaceStatus, WorkspaceError> {
        let dirty = if let Some(journal) = self.dirty_journal(&handle.workspace_id)
            && journal.is_authoritative()
        {
            journal.entries()
        } else {
            let ws_dir = Path::new(&handle.root_path);
            if !ws_dir.is_dir() {
                return Err(WorkspaceError::WorkspaceNotFound(
                    handle.workspace_id.to_string(),
                ));
            }
            let baseline = self.load_baseline(&handle.workspace_id)?;
            let record = self.load_record(&handle.workspace_id)?;
            let scanned =
                scan_handle_dirty(handle, ws_dir, &baseline, record.as_ref(), &self.state_root)?;
            if self.dirty_journal(&handle.workspace_id).is_none() {
                self.insert_journal(handle.workspace_id.clone(), DirtyJournal::unauthoritative());
            }
            scanned
        };

        Ok(WorkspaceStatus {
            workspace_id: handle.workspace_id.clone(),
            base_changeset: handle.base_changeset,
            dirty,
        })
    }

    /// Computes before/after byte sizes and [`dvalin_core::BlobId`] digests ONLY for edited files
    /// in `handle`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::WorkspaceNotFound`] if the workspace or baseline is missing, or
    /// [`WorkspaceError::IoPath`] / [`WorkspaceError::ManifestCorrupted`] on scan/diff failure.
    pub fn diff_workspace(
        &self,
        handle: &WorkspaceHandle,
    ) -> std::result::Result<Vec<FileDiffEntry>, WorkspaceError> {
        let baseline = self.load_baseline(&handle.workspace_id)?;
        let record = self.load_record(&handle.workspace_id)?;
        let ws_dir = Path::new(&handle.root_path);
        if !ws_dir.is_dir() {
            return Err(WorkspaceError::WorkspaceNotFound(
                handle.workspace_id.to_string(),
            ));
        }

        let dirty =
            scan_handle_dirty(handle, ws_dir, &baseline, record.as_ref(), &self.state_root)?;
        let manifest = record
            .as_ref()
            .and_then(|rec| self.projection_cache.cached_manifest(&rec.root_tree));
        diff_workspace_files(ws_dir, &baseline, &dirty, manifest.as_deref())
    }

    fn meta_path(&self, workspace_id: &WorkspaceId) -> PathBuf {
        self.state_root.join(format!("{workspace_id}.meta.json"))
    }

    fn resolve_workspace_dir(
        &self,
        request: &MaterializeRequest,
    ) -> std::result::Result<PathBuf, WorkspaceError> {
        let Some(hint) = &request.destination_hint else {
            return Ok(self
                .config
                .workspaces_root
                .join(request.workspace_id.as_str()));
        };

        if hint.trim().is_empty() || hint.contains('\0') {
            return Err(WorkspaceError::Unsupported(
                "destination_hint must not be empty or contain NUL bytes".to_owned(),
            ));
        }

        let abs_workspaces_root = absolutize_path(&self.config.workspaces_root)?;
        let canon_workspaces_root = canonicalize_with_missing_tail(&abs_workspaces_root)?;
        let candidate = build_confined_candidate(&abs_workspaces_root, Path::new(hint))?;
        let resolved = canonicalize_with_missing_tail(&candidate)?;

        if !resolved.starts_with(&canon_workspaces_root) || resolved == canon_workspaces_root {
            return Err(WorkspaceError::Unsupported(format!(
                "destination_hint `{hint}` escapes workspaces_root `{}`",
                self.config.workspaces_root.display()
            )));
        }

        if let Ok(rel) = resolved.strip_prefix(&canon_workspaces_root)
            && rel.components().next() == Some(Component::Normal(OsStr::new(".dvalin-state")))
        {
            return Err(WorkspaceError::Unsupported(format!(
                "destination_hint `{hint}` cannot target `.dvalin-state`"
            )));
        }

        Ok(resolved)
    }

    fn ensure_workspace_absent(
        &self,
        workspace_id: &WorkspaceId,
        ws_dir: &Path,
    ) -> std::result::Result<(), WorkspaceError> {
        if self.index_path(workspace_id).exists() || self.meta_path(workspace_id).exists() {
            return Err(WorkspaceError::WorkspaceExists(workspace_id.to_string()));
        }
        match fs::symlink_metadata(ws_dir) {
            Ok(meta) => {
                if meta.is_dir()
                    && fs::read_dir(ws_dir)
                        .map_err(|err| {
                            WorkspaceError::io_path("check destination workspace", ws_dir, err)
                        })?
                        .next()
                        .is_none()
                {
                    Ok(())
                } else {
                    Err(WorkspaceError::WorkspaceExists(
                        ws_dir.display().to_string(),
                    ))
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(WorkspaceError::io_path(
                "stat workspace destination",
                ws_dir,
                err,
            )),
        }
    }

    fn load_baseline(
        &self,
        workspace_id: &WorkspaceId,
    ) -> std::result::Result<Arc<BaselineIndex>, WorkspaceError> {
        if let Some(cached) = self
            .baselines
            .read()
            .ok()
            .and_then(|guard| guard.get(workspace_id).cloned())
        {
            return Ok(cached);
        }

        let idx_path = self.index_path(workspace_id);
        if !idx_path.is_file() {
            return Err(WorkspaceError::WorkspaceNotFound(workspace_id.to_string()));
        }
        let loaded = Arc::new(BaselineIndex::load_from_path(&idx_path)?);
        self.insert_baseline(workspace_id.clone(), Arc::clone(&loaded));
        Ok(loaded)
    }

    fn load_record(
        &self,
        workspace_id: &WorkspaceId,
    ) -> std::result::Result<Option<WorkspaceRecord>, WorkspaceError> {
        if let Some(cached) = self
            .records
            .read()
            .ok()
            .and_then(|guard| guard.get(workspace_id).cloned())
        {
            return Ok(Some(cached));
        }

        let meta_path = self.meta_path(workspace_id);
        if !meta_path.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(&meta_path)
            .map_err(|err| WorkspaceError::io_path("read workspace metadata", &meta_path, err))?;
        let record: WorkspaceRecord = serde_json::from_slice(&bytes).map_err(|err| {
            WorkspaceError::ManifestCorrupted(format!(
                "corrupted workspace metadata `{}`: {err}",
                meta_path.display()
            ))
        })?;
        self.insert_record(workspace_id.clone(), record.clone());
        Ok(Some(record))
    }

    fn save_record(&self, record: &WorkspaceRecord) -> std::result::Result<(), WorkspaceError> {
        let meta_path = self.meta_path(&record.workspace_id);
        if let Some(parent) = meta_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| WorkspaceError::io_path("create state dir", parent, err))?;
        }
        let encoded = serde_json::to_vec(record)?;
        let seq = META_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = meta_path.with_extension(format!("meta.tmp.{}.{seq}", std::process::id()));
        let write_result = (|| -> std::result::Result<(), WorkspaceError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|err| WorkspaceError::io_path("create temp metadata", &tmp_path, err))?;
            file.write_all(&encoded)
                .map_err(|err| WorkspaceError::io_path("write temp metadata", &tmp_path, err))?;
            file.flush()
                .map_err(|err| WorkspaceError::io_path("flush temp metadata", &tmp_path, err))?;
            fs::rename(&tmp_path, &meta_path)
                .map_err(|err| WorkspaceError::io_path("rename metadata", &meta_path, err))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    fn insert_baseline(&self, id: WorkspaceId, baseline: Arc<BaselineIndex>) {
        let mut guard = match self.baselines.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(id, baseline);
    }

    fn insert_record(&self, id: WorkspaceId, record: WorkspaceRecord) {
        let mut guard = match self.records.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(id, record);
    }

    fn insert_journal(&self, id: WorkspaceId, journal: DirtyJournal) {
        let mut guard = match self.journals.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(id, journal);
    }
}

#[async_trait]
impl WorkspaceProvider for LocalWorkspaceProvider {
    async fn materialize(
        &self,
        request: MaterializeRequest,
        cas: &dyn CasStore,
    ) -> Result<WorkspaceHandle> {
        let ws_dir = self.resolve_workspace_dir(&request)?;
        self.ensure_workspace_absent(&request.workspace_id, &ws_dir)?;

        fs::create_dir_all(&self.config.workspaces_root).map_err(|err| {
            WorkspaceError::io_path("create workspaces root", &self.config.workspaces_root, err)
        })?;
        fs::create_dir_all(&self.state_root)
            .map_err(|err| WorkspaceError::io_path("create state root", &self.state_root, err))?;

        let (proj_dir, manifest, proj_baseline) = self
            .projection_cache
            .ensure_projected_with_baseline(&request.root_tree, cas)
            .await?;

        let materialized = if request.sparse_prefixes.is_empty() {
            materialize_full(
                &request.workspace_id,
                &proj_dir,
                &ws_dir,
                &self.state_root,
                self.config.backend_preference,
                &manifest,
                &proj_baseline,
            )?
        } else {
            let (backend, baseline) = materialize_sparse(
                &proj_dir,
                &ws_dir,
                &manifest,
                &request.sparse_prefixes,
                self.config.backend_preference,
            )?;
            MaterializedTree {
                backend,
                overlay_dir: None,
                overlay_upperdir: None,
                baseline: Arc::new(baseline),
            }
        };

        let idx_path = self.index_path(&request.workspace_id);
        materialized.baseline.save_to_path(&idx_path)?;

        let record = WorkspaceRecord {
            workspace_id: request.workspace_id.clone(),
            base_changeset: request.changeset,
            root_tree: request.root_tree,
            backend: materialized.backend,
            root_path: ws_dir.clone(),
            overlay_dir: materialized.overlay_dir,
            overlay_upperdir: materialized.overlay_upperdir,
            sparse_prefixes: request.sparse_prefixes.clone(),
        };
        self.save_record(&record)?;

        self.insert_baseline(request.workspace_id.clone(), materialized.baseline);
        self.insert_record(request.workspace_id.clone(), record);
        self.insert_journal(request.workspace_id.clone(), DirtyJournal::new());

        Ok(WorkspaceHandle {
            workspace_id: request.workspace_id,
            backend: materialized.backend,
            root_path: ws_dir.to_string_lossy().into_owned(),
            base_changeset: request.changeset,
        })
    }

    async fn status(
        &self,
        handle: &WorkspaceHandle,
        cas: &dyn CasStore,
    ) -> Result<WorkspaceStatus> {
        let _ = cas;
        let baseline = self.load_baseline(&handle.workspace_id)?;
        let record = self.load_record(&handle.workspace_id)?;
        let ws_dir = Path::new(&handle.root_path);
        if !ws_dir.is_dir() {
            return Err(WorkspaceError::WorkspaceNotFound(handle.workspace_id.to_string()).into());
        }

        let dirty =
            scan_handle_dirty(handle, ws_dir, &baseline, record.as_ref(), &self.state_root)?;

        Ok(WorkspaceStatus {
            workspace_id: handle.workspace_id.clone(),
            base_changeset: handle.base_changeset,
            dirty,
        })
    }

    async fn destroy(&self, workspace_id: &WorkspaceId) -> Result<()> {
        if let Ok(mut guard) = self.baselines.write() {
            guard.remove(workspace_id);
        }
        if let Ok(mut guard) = self.journals.write() {
            guard.remove(workspace_id);
        }
        let cached_record = if let Ok(mut guard) = self.records.write() {
            guard.remove(workspace_id)
        } else {
            None
        };

        let meta_path = self.meta_path(workspace_id);
        let disk_record = if cached_record.is_some() {
            cached_record
        } else if meta_path.is_file() {
            fs::read(&meta_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<WorkspaceRecord>(&bytes).ok())
        } else {
            None
        };

        let (root_path, backend, overlay_dir) = match disk_record {
            Some(rec) => (rec.root_path, Some(rec.backend), rec.overlay_dir),
            None => (
                self.config.workspaces_root.join(workspace_id.as_str()),
                None,
                Some(self.state_root.join(format!("{workspace_id}.overlay"))),
            ),
        };

        #[cfg(target_os = "linux")]
        if backend == Some(WorkspaceBackendKind::LinuxOverlayFs)
            || is_path_mounted_in_proc(&root_path)
        {
            unmount_overlay(&root_path)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = backend;

        if let Some(ovl_dir) = overlay_dir {
            remove_dir_if_exists(&ovl_dir)?;
        }
        remove_dir_if_exists(&root_path)?;
        remove_file_if_exists(&self.index_path(workspace_id))?;
        remove_file_if_exists(&meta_path)?;

        Ok(())
    }

    fn backend_kind(&self) -> WorkspaceBackendKind {
        effective_backend_kind(self.config.backend_preference)
    }
}

const fn effective_backend_kind(pref: CowBackendPreference) -> WorkspaceBackendKind {
    match pref {
        CowBackendPreference::Auto => {
            if cfg!(target_os = "macos") {
                WorkspaceBackendKind::MacOsClonefile
            } else if cfg!(target_os = "linux") {
                WorkspaceBackendKind::LinuxFiclone
            } else {
                WorkspaceBackendKind::FallbackCopy
            }
        }
        CowBackendPreference::MacOsClonefile => {
            if cfg!(target_os = "macos") {
                WorkspaceBackendKind::MacOsClonefile
            } else {
                WorkspaceBackendKind::FallbackCopy
            }
        }
        CowBackendPreference::LinuxFiclone => {
            if cfg!(target_os = "linux") {
                WorkspaceBackendKind::LinuxFiclone
            } else {
                WorkspaceBackendKind::FallbackCopy
            }
        }
        CowBackendPreference::LinuxOverlayFs => {
            if cfg!(target_os = "linux") {
                WorkspaceBackendKind::LinuxOverlayFs
            } else {
                WorkspaceBackendKind::FallbackCopy
            }
        }
        CowBackendPreference::FallbackCopy => WorkspaceBackendKind::FallbackCopy,
    }
}

fn scan_handle_dirty(
    handle: &WorkspaceHandle,
    ws_dir: &Path,
    baseline: &BaselineIndex,
    record: Option<&WorkspaceRecord>,
    state_root: &Path,
) -> std::result::Result<Vec<dvalin_core::DirtyEntry>, WorkspaceError> {
    match handle.backend {
        WorkspaceBackendKind::LinuxOverlayFs => {
            let upperdir = record
                .and_then(|rec| rec.overlay_upperdir.clone())
                .unwrap_or_else(|| {
                    state_root
                        .join(format!("{}.overlay", handle.workspace_id))
                        .join("upper")
                });
            scan_overlay_upperdir(&upperdir, &baseline.tracked_paths())
        }
        WorkspaceBackendKind::MacOsClonefile
        | WorkspaceBackendKind::LinuxFiclone
        | WorkspaceBackendKind::FallbackCopy => scan_dirty_entries(ws_dir, baseline),
    }
}

struct MaterializedTree {
    backend: WorkspaceBackendKind,
    overlay_dir: Option<PathBuf>,
    overlay_upperdir: Option<PathBuf>,
    baseline: Arc<BaselineIndex>,
}

fn materialize_full(
    workspace_id: &WorkspaceId,
    proj_dir: &Path,
    ws_dir: &Path,
    state_root: &Path,
    pref: CowBackendPreference,
    manifest: &ProjectionManifest,
    proj_baseline: &Arc<BaselineIndex>,
) -> std::result::Result<MaterializedTree, WorkspaceError> {
    #[cfg(target_os = "linux")]
    if pref == CowBackendPreference::LinuxOverlayFs {
        let overlay_dir = state_root.join(format!("{workspace_id}.overlay"));
        let upper_dir = overlay_dir.join("upper");
        let work_dir = overlay_dir.join("work");
        let layout = OverlayLayout::new(
            proj_dir.to_path_buf(),
            upper_dir.clone(),
            work_dir,
            ws_dir.to_path_buf(),
        );

        if mount_overlay(&layout).is_ok() {
            let baseline = Arc::new(baseline_from_manifest(manifest));
            return Ok(MaterializedTree {
                backend: WorkspaceBackendKind::LinuxOverlayFs,
                overlay_dir: Some(overlay_dir),
                overlay_upperdir: Some(upper_dir),
                baseline,
            });
        }

        let _ = fs::remove_dir_all(&overlay_dir);
        let _ = fs::remove_dir_all(ws_dir);
        let outcome = clone_dir_cow_detailed(proj_dir, ws_dir, CowBackendPreference::LinuxFiclone)?;
        let mut baseline = capture_baseline_from_dir(ws_dir)?;
        baseline.populate_blob_ids_from_manifest(manifest);
        return Ok(MaterializedTree {
            backend: outcome.backend,
            overlay_dir: None,
            overlay_upperdir: None,
            baseline: Arc::new(baseline),
        });
    }

    #[cfg(not(target_os = "linux"))]
    let _ = (workspace_id, state_root);

    let outcome = clone_dir_cow_detailed(proj_dir, ws_dir, pref)?;
    let baseline = if outcome.preserved_timestamps {
        Arc::clone(proj_baseline)
    } else {
        let mut captured = capture_baseline_from_dir(ws_dir)?;
        captured.populate_blob_ids_from_manifest(manifest);
        Arc::new(captured)
    };
    Ok(MaterializedTree {
        backend: outcome.backend,
        overlay_dir: None,
        overlay_upperdir: None,
        baseline,
    })
}

#[cfg(target_os = "linux")]
fn baseline_from_manifest(manifest: &ProjectionManifest) -> BaselineIndex {
    let entries = manifest
        .entries
        .iter()
        .map(|(path, blob_id, size, mode)| BaselineEntry {
            path: path.clone(),
            size: *size,
            mtime_ns: 0,
            is_symlink: *mode == FileMode::Symlink,
            ino: None,
            ctime_ns: None,
            mode_exec: *mode == FileMode::Executable,
            blob_id: Some(*blob_id),
        })
        .collect();
    BaselineIndex::new(entries)
}

fn materialize_sparse(
    proj_dir: &Path,
    ws_dir: &Path,
    manifest: &ProjectionManifest,
    sparse_prefixes: &[CanonicalPath],
    pref: CowBackendPreference,
) -> std::result::Result<(WorkspaceBackendKind, BaselineIndex), WorkspaceError> {
    validate_sparse_backend_pref(pref)?;

    if ws_dir.exists() {
        fs::remove_dir(ws_dir)
            .map_err(|err| WorkspaceError::io_path("prepare sparse workspace dir", ws_dir, err))?;
    }
    fs::create_dir_all(ws_dir)
        .map_err(|err| WorkspaceError::io_path("create sparse workspace root", ws_dir, err))?;

    let try_reflink = !matches!(pref, CowBackendPreference::FallbackCopy);
    let mut used_fallback_copy = !try_reflink;
    let mut baseline_entries = Vec::new();

    let matched = manifest.matching_prefixes(sparse_prefixes);
    for &(ref rel_path, blob_id, _, mode) in matched {
        let src = proj_dir.join(rel_path.as_str());
        let dst = ws_dir.join(rel_path.as_str());
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| WorkspaceError::io_path("create sparse parent dir", parent, err))?;
        }

        let is_symlink = mode == FileMode::Symlink;
        if clone_entry_file(&src, &dst, is_symlink, try_reflink)? {
            used_fallback_copy = true;
        }

        let meta = fs::symlink_metadata(&dst)
            .map_err(|err| WorkspaceError::io_path("stat sparse cloned entry", &dst, err))?;
        let stat = extract_entry_stat(&meta, &dst, is_symlink)?;
        baseline_entries.push(BaselineEntry {
            path: rel_path.clone(),
            size: stat.size,
            mtime_ns: stat.mtime_ns,
            is_symlink,
            ino: stat.ino,
            ctime_ns: stat.ctime_ns,
            mode_exec: if cfg!(unix) {
                stat.mode_exec
            } else {
                mode == FileMode::Executable
            },
            blob_id: Some(blob_id),
        });
    }

    let backend = if !try_reflink || used_fallback_copy {
        WorkspaceBackendKind::FallbackCopy
    } else if cfg!(target_os = "macos") {
        WorkspaceBackendKind::MacOsClonefile
    } else if cfg!(target_os = "linux") {
        WorkspaceBackendKind::LinuxFiclone
    } else {
        WorkspaceBackendKind::FallbackCopy
    };

    Ok((
        backend,
        BaselineIndex::with_racy_cutoff(baseline_entries, Some(current_unix_ns())),
    ))
}

fn absolutize_path(path: &Path) -> std::result::Result<PathBuf, WorkspaceError> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| WorkspaceError::io_path("read current directory", path, err))?
            .join(path)
    };
    Ok(normalize_lexical(&joined))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn build_confined_candidate(
    abs_workspaces_root: &Path,
    hint_path: &Path,
) -> std::result::Result<PathBuf, WorkspaceError> {
    for comp in hint_path.components() {
        match comp {
            Component::ParentDir => {
                return Err(WorkspaceError::Unsupported(format!(
                    "destination_hint `{}` must not contain `..` traversal components",
                    hint_path.display()
                )));
            }
            Component::Prefix(_) => {
                return Err(WorkspaceError::Unsupported(format!(
                    "destination_hint `{}` must not contain platform path prefixes",
                    hint_path.display()
                )));
            }
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }

    let mut out = if hint_path.is_absolute() {
        PathBuf::new()
    } else {
        abs_workspaces_root.to_path_buf()
    };
    for comp in hint_path.components() {
        match comp {
            Component::RootDir | Component::Normal(_) => out.push(comp.as_os_str()),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {}
        }
    }
    Ok(out)
}

fn canonicalize_with_missing_tail(path: &Path) -> std::result::Result<PathBuf, WorkspaceError> {
    let mut cur = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(_meta) => {
                let mut resolved = fs::canonicalize(&cur).map_err(|err| {
                    WorkspaceError::Unsupported(format!(
                        "cannot resolve destination path `{}`: {err}",
                        cur.display()
                    ))
                })?;
                for seg in tail.into_iter().rev() {
                    resolved.push(seg);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(file_name) = cur.file_name().map(OsStr::to_os_string) else {
                    return Err(WorkspaceError::Unsupported(format!(
                        "cannot resolve root of destination path `{}`",
                        path.display()
                    )));
                };
                tail.push(file_name);
                if !cur.pop() {
                    return Err(WorkspaceError::Unsupported(format!(
                        "cannot resolve destination path `{}`",
                        path.display()
                    )));
                }
            }
            Err(err) => {
                return Err(WorkspaceError::io_path("stat destination path", &cur, err));
            }
        }
    }
}

fn validate_sparse_backend_pref(
    pref: CowBackendPreference,
) -> std::result::Result<(), WorkspaceError> {
    match pref {
        CowBackendPreference::Auto | CowBackendPreference::FallbackCopy => Ok(()),
        CowBackendPreference::MacOsClonefile => {
            if cfg!(target_os = "macos") {
                Ok(())
            } else {
                Err(WorkspaceError::Unsupported(
                    "`macOS` clonefile() is only supported on `macOS`".to_owned(),
                ))
            }
        }
        CowBackendPreference::LinuxFiclone | CowBackendPreference::LinuxOverlayFs => {
            if cfg!(target_os = "linux") {
                Ok(())
            } else {
                Err(WorkspaceError::Unsupported(format!(
                    "{pref:?} is only supported on Linux"
                )))
            }
        }
    }
}

fn remove_dir_if_exists(path: &Path) -> std::result::Result<(), WorkspaceError> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(WorkspaceError::io_path(
            "remove workspace directory",
            path,
            err,
        )),
    }
}

fn remove_file_if_exists(path: &Path) -> std::result::Result<(), WorkspaceError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(WorkspaceError::io_path(
            "remove workspace state file",
            path,
            err,
        )),
    }
}
