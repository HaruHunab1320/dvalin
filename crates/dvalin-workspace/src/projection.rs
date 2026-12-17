//! Shared read-only-by-contract CAS tree projection cache and symlink validation.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use dvalin_core::{
    BlobId, CanonicalPath, CasStore, DvalinError, EntryKind, FileMode, Tree, TreeId,
    validate_segment, validate_symlink_chains, validate_tree_case_collisions,
};
use serde::{Deserialize, Serialize};

use crate::cow::create_symlink;
use crate::error::WorkspaceError;
use crate::status::{
    BaselineEntry, BaselineIndex, capture_baseline_from_dir, current_unix_ns, metadata_mtime_ns,
};

const MAX_TREE_DEPTH: usize = 256;

static MANIFEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Cached flat manifest of all leaf entries (files and symlinks) in a projected [`TreeId`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionManifest {
    /// Canonical root tree identifier corresponding to this projection.
    pub tree_id: TreeId,
    /// Flattened, deterministically sorted entries `(path, blob_id, size, mode)`.
    pub entries: Vec<(CanonicalPath, BlobId, u64, FileMode)>,
}

impl ProjectionManifest {
    /// Creates a [`ProjectionManifest`] sorted deterministically by [`CanonicalPath`].
    #[must_use]
    pub fn new(tree_id: TreeId, mut entries: Vec<(CanonicalPath, BlobId, u64, FileMode)>) -> Self {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Self { tree_id, entries }
    }

    /// Returns the number of leaf entries in this manifest.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the projected tree contains zero leaf entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Collects the set of all tracked [`CanonicalPath`] values in this manifest.
    #[must_use]
    pub fn tracked_paths(&self) -> BTreeSet<CanonicalPath> {
        self.entries
            .iter()
            .map(|(path, _, _, _)| path.clone())
            .collect()
    }

    /// Looks up the full manifest tuple `(path, blob_id, size, mode)` for `path`, if present.
    #[must_use]
    pub fn entry(&self, path: &CanonicalPath) -> Option<&(CanonicalPath, BlobId, u64, FileMode)> {
        self.entries
            .binary_search_by(|(entry_path, _, _, _)| entry_path.cmp(path))
            .ok()
            .map(|idx| &self.entries[idx])
    }

    /// Looks up the base [`BlobId`] for `path`, if present in this manifest.
    #[must_use]
    pub fn blob_id(&self, path: &CanonicalPath) -> Option<BlobId> {
        self.entry(path).map(|(_, id, _, _)| *id)
    }

    /// Returns references to entries matching at least one prefix in `prefixes`.
    ///
    /// If `prefixes` is empty, returns all entries in the manifest.
    #[must_use]
    pub fn matching_prefixes(
        &self,
        prefixes: &[CanonicalPath],
    ) -> Vec<&(CanonicalPath, BlobId, u64, FileMode)> {
        if prefixes.is_empty() {
            return self.entries.iter().collect();
        }
        self.entries
            .iter()
            .filter(|(path, _, _, _)| {
                prefixes
                    .iter()
                    .any(|prefix| path.starts_with_prefix(prefix))
            })
            .collect()
    }

    /// Atomically persists this manifest as JSON to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::IoPath`] or [`WorkspaceError::Serialization`] on write failure.
    pub fn save_to_path(&self, path: &Path) -> Result<(), WorkspaceError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| WorkspaceError::io_path("create manifest parent", parent, err))?;
        }
        let encoded = serde_json::to_vec(self)?;
        let seq = MANIFEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = path.with_extension(format!("manifest.tmp.{}.{seq}", std::process::id()));
        let write_result = (|| -> Result<(), WorkspaceError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|err| WorkspaceError::io_path("create temp manifest", &tmp_path, err))?;
            file.write_all(&encoded)
                .map_err(|err| WorkspaceError::io_path("write temp manifest", &tmp_path, err))?;
            file.flush()
                .map_err(|err| WorkspaceError::io_path("flush temp manifest", &tmp_path, err))?;
            fs::rename(&tmp_path, path)
                .map_err(|err| WorkspaceError::io_path("rename manifest", path, err))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    /// Loads and validates a [`ProjectionManifest`] from JSON at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::ManifestCorrupted`] if the JSON is malformed, `tree_id` does not
    /// match `expected_tree`, or any entry violates [`FileMode`] / [`CanonicalPath`] invariants, or
    /// [`WorkspaceError::IoPath`] if `path` cannot be read.
    pub fn load_from_path(
        path: &Path,
        expected_tree: Option<&TreeId>,
    ) -> Result<Self, WorkspaceError> {
        let bytes =
            fs::read(path).map_err(|err| WorkspaceError::io_path("read manifest", path, err))?;
        let mut manifest: Self = serde_json::from_slice(&bytes).map_err(|err| {
            WorkspaceError::ManifestCorrupted(format!(
                "invalid projection manifest `{}`: {err}",
                path.display()
            ))
        })?;

        if let Some(expected) = expected_tree
            && &manifest.tree_id != expected
        {
            return Err(WorkspaceError::ManifestCorrupted(format!(
                "projection manifest `{}` tree_id mismatch: expected {expected}, got {}",
                path.display(),
                manifest.tree_id
            )));
        }

        let mut seen = BTreeSet::new();
        let mut dir_prefixes = BTreeSet::new();
        for (entry_path, _, _, mode) in &manifest.entries {
            if !seen.insert(entry_path.clone()) {
                return Err(WorkspaceError::ManifestCorrupted(format!(
                    "duplicate entry `{entry_path}` in projection manifest `{}`",
                    path.display()
                )));
            }
            if matches!(mode, FileMode::Directory) {
                return Err(WorkspaceError::ManifestCorrupted(format!(
                    "unexpected directory mode for leaf `{entry_path}` in manifest `{}`",
                    path.display()
                )));
            }
            let mut cur = entry_path.parent();
            while let Some(parent) = cur {
                if !dir_prefixes.insert(parent.clone()) {
                    break;
                }
                cur = parent.parent();
            }
        }
        validate_tree_case_collisions(seen.iter().chain(dir_prefixes.iter())).map_err(|err| {
            WorkspaceError::ManifestCorrupted(format!(
                "case-folding collision in projection manifest `{}`: {err}",
                path.display()
            ))
        })?;

        manifest.entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(manifest)
    }
}

/// Validates that a symbolic link at `link_rel_path` with target `target` cannot escape the
/// workspace root or inject control/platform-absolute paths.
///
/// Delegates to [`dvalin_core::validate_symlink_target`] and maps path-validation errors into
/// [`WorkspaceError::SymlinkEscape`].
///
/// # Examples
///
/// ```
/// use dvalin_core::CanonicalPath;
/// use dvalin_workspace::validate_symlink_target;
///
/// let inside = CanonicalPath::parse("crates/app/link")?;
/// assert!(validate_symlink_target(&inside, "../lib.rs").is_ok());
/// assert!(validate_symlink_target(&inside, "../../../etc/passwd").is_err());
/// assert!(validate_symlink_target(&inside, "/etc/passwd").is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// Returns [`WorkspaceError::SymlinkEscape`] if any security rule is violated.
pub fn validate_symlink_target(
    link_rel_path: &CanonicalPath,
    target: &str,
) -> Result<(), WorkspaceError> {
    dvalin_core::validate_symlink_target(link_rel_path, target).map_err(|err| match err {
        DvalinError::InvalidPath { reason, .. } => WorkspaceError::SymlinkEscape {
            path: link_rel_path.to_string(),
            target: target.to_owned(),
            reason,
        },
        other => WorkspaceError::Core(other),
    })
}

/// Thread-safe, per-tree locked cache managing shared read-only-by-contract CAS tree
/// projections under `<cache_root>/projections/<tree_id>/`.
#[derive(Debug)]
pub struct ProjectionCache {
    projections_root: PathBuf,
    manifests: RwLock<HashMap<TreeId, Arc<CachedProjection>>>,
    tree_locks: Mutex<HashMap<TreeId, Arc<tokio::sync::Mutex<()>>>>,
    staging_seq: AtomicU64,
}

#[derive(Debug)]
struct CachedProjection {
    manifest: Arc<ProjectionManifest>,
    baseline: Arc<BaselineIndex>,
}

impl ProjectionCache {
    /// Creates a new [`ProjectionCache`] rooted at `cache_root/projections`.
    #[must_use]
    pub fn new(cache_root: impl AsRef<Path>) -> Self {
        Self {
            projections_root: cache_root.as_ref().join("projections"),
            manifests: RwLock::new(HashMap::new()),
            tree_locks: Mutex::new(HashMap::new()),
            staging_seq: AtomicU64::new(0),
        }
    }

    /// Returns the directory path `<cache_root>/projections` hosting projected trees.
    #[must_use]
    pub fn projections_root(&self) -> &Path {
        &self.projections_root
    }

    /// Returns the deterministic projection directory path for `tree_id`.
    #[must_use]
    pub fn projection_dir(&self, tree_id: &TreeId) -> PathBuf {
        self.projections_root.join(tree_id.to_hex())
    }

    /// Returns the deterministic persisted manifest path for `tree_id`.
    #[must_use]
    pub fn manifest_path(&self, tree_id: &TreeId) -> PathBuf {
        self.projections_root
            .join(format!("{}.manifest.json", tree_id.to_hex()))
    }

    /// Looks up a cached [`ProjectionManifest`] in memory without touching disk or CAS.
    #[must_use]
    pub fn cached_manifest(&self, tree_id: &TreeId) -> Option<Arc<ProjectionManifest>> {
        self.manifests
            .read()
            .ok()
            .and_then(|guard| guard.get(tree_id).map(|entry| Arc::clone(&entry.manifest)))
    }

    fn cached_entry(
        &self,
        tree_id: &TreeId,
    ) -> Option<(Arc<ProjectionManifest>, Arc<BaselineIndex>)> {
        self.manifests.read().ok().and_then(|guard| {
            guard
                .get(tree_id)
                .map(|entry| (Arc::clone(&entry.manifest), Arc::clone(&entry.baseline)))
        })
    }

    /// Ensures `tree_id` is materialized once under `<cache_root>/projections/<tree_id>/`
    /// and returns `(projection_dir, Arc<ProjectionManifest>)`.
    ///
    /// Concurrent callers requesting the same `tree_id` serialize on a per-tree mutex while
    /// distinct trees materialize in parallel. Files and directories are first materialized into an
    /// isolated staging directory and published via atomic rename.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::SymlinkEscape`] if any symlink violates containment rules,
    /// [`WorkspaceError::ManifestCorrupted`] if a cached manifest on disk is invalid,
    /// [`WorkspaceError::Core`] on CAS/validation failures, or [`WorkspaceError::IoPath`] on I/O
    /// errors.
    pub async fn ensure_projected(
        &self,
        tree_id: &TreeId,
        cas: &dyn CasStore,
    ) -> Result<(PathBuf, Arc<ProjectionManifest>), WorkspaceError> {
        let (proj_dir, manifest, _baseline) =
            self.ensure_projected_with_baseline(tree_id, cas).await?;
        Ok((proj_dir, manifest))
    }

    pub(crate) async fn ensure_projected_with_baseline(
        &self,
        tree_id: &TreeId,
        cas: &dyn CasStore,
    ) -> Result<(PathBuf, Arc<ProjectionManifest>, Arc<BaselineIndex>), WorkspaceError> {
        let proj_dir = self.projection_dir(tree_id);
        let manifest_path = self.manifest_path(tree_id);

        if let Some((manifest, baseline)) = self.cached_entry(tree_id)
            && proj_dir.is_dir()
        {
            return Ok((proj_dir, manifest, baseline));
        }

        let per_tree_lock = self.per_tree_lock(tree_id);
        let _guard = per_tree_lock.lock().await;

        if let Some((manifest, baseline)) = self.cached_entry(tree_id)
            && proj_dir.is_dir()
        {
            return Ok((proj_dir, manifest, baseline));
        }

        if proj_dir.is_dir() {
            let loaded = if manifest_path.is_file() {
                Arc::new(ProjectionManifest::load_from_path(
                    &manifest_path,
                    Some(tree_id),
                )?)
            } else {
                // Directory exists on disk without manifest (e.g. external or recovered projection):
                // reconstruct and validate manifest from CAS without rewriting tree files.
                let rebuilt = Arc::new(collect_manifest_from_cas(*tree_id, cas).await?);
                rebuilt.save_to_path(&manifest_path)?;
                rebuilt
            };
            let baseline = Arc::new(capture_projection_baseline(&proj_dir, &loaded)?);
            self.insert_cached_entry(*tree_id, Arc::clone(&loaded), Arc::clone(&baseline));
            return Ok((proj_dir, loaded, baseline));
        }

        let (manifest, baseline) = self
            .materialize_atomic(tree_id, &proj_dir, &manifest_path, cas)
            .await?;
        let arc_manifest = Arc::new(manifest);
        let arc_baseline = Arc::new(baseline);
        self.insert_cached_entry(
            *tree_id,
            Arc::clone(&arc_manifest),
            Arc::clone(&arc_baseline),
        );
        Ok((proj_dir, arc_manifest, arc_baseline))
    }

    fn per_tree_lock(&self, tree_id: &TreeId) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = match self.tree_locks.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(
            locks
                .entry(*tree_id)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn insert_cached_entry(
        &self,
        tree_id: TreeId,
        manifest: Arc<ProjectionManifest>,
        baseline: Arc<BaselineIndex>,
    ) {
        let mut guard = match self.manifests.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(tree_id, Arc::new(CachedProjection { manifest, baseline }));
    }

    async fn materialize_atomic(
        &self,
        tree_id: &TreeId,
        proj_dir: &Path,
        manifest_path: &Path,
        cas: &dyn CasStore,
    ) -> Result<(ProjectionManifest, BaselineIndex), WorkspaceError> {
        let plan = collect_validated_tree_plan(*tree_id, cas).await?;

        fs::create_dir_all(&self.projections_root).map_err(|err| {
            WorkspaceError::io_path("create projections root", &self.projections_root, err)
        })?;

        let seq = self.staging_seq.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let hex = tree_id.to_hex();
        let staging_dir = self
            .projections_root
            .join(format!(".staging-{hex}-{pid}-{seq}"));
        let staging_manifest = self
            .projections_root
            .join(format!(".staging-{hex}-{pid}-{seq}.manifest.json"));

        let mut cleanup = StagingCleanup::new(staging_dir.clone(), staging_manifest.clone());

        fs::create_dir_all(&staging_dir)
            .map_err(|err| WorkspaceError::io_path("create staging dir", &staging_dir, err))?;

        let (manifest, mut baseline) =
            write_tree_plan_to_dir(*tree_id, plan, &staging_dir, cas).await?;
        manifest.save_to_path(&staging_manifest)?;

        if proj_dir.exists() {
            if !manifest_path.is_file() {
                fs::rename(&staging_manifest, manifest_path).map_err(|err| {
                    WorkspaceError::io_path("publish projection manifest", manifest_path, err)
                })?;
            }
            baseline = capture_projection_baseline(proj_dir, &manifest)?;
        } else {
            fs::rename(&staging_manifest, manifest_path).map_err(|err| {
                WorkspaceError::io_path("publish projection manifest", manifest_path, err)
            })?;
            match fs::rename(&staging_dir, proj_dir) {
                Ok(()) => {
                    cleanup.disarm();
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty
                    ) || proj_dir.is_dir() =>
                {
                    // Another process finished publishing the identical tree concurrently.
                    if !manifest_path.is_file() {
                        manifest.save_to_path(manifest_path)?;
                    }
                    baseline = capture_projection_baseline(proj_dir, &manifest)?;
                }
                Err(err) => {
                    return Err(WorkspaceError::io_path(
                        "publish projection directory",
                        proj_dir,
                        err,
                    ));
                }
            }
        }

        Ok((manifest, baseline))
    }
}

struct StagingCleanup {
    dir: PathBuf,
    manifest: PathBuf,
    armed: bool,
}

impl StagingCleanup {
    const fn new(dir: PathBuf, manifest: PathBuf) -> Self {
        Self {
            dir,
            manifest,
            armed: true,
        }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.dir);
            let _ = fs::remove_file(&self.manifest);
        }
    }
}

struct TraversalFrame {
    tree_id: TreeId,
    parent_rel: Option<CanonicalPath>,
    ancestors: Vec<TreeId>,
}

struct PlannedBlob {
    path: CanonicalPath,
    id: BlobId,
    size: u64,
    mode: FileMode,
}

struct PlannedSymlink {
    path: CanonicalPath,
    target_id: BlobId,
    size: u64,
    target_str: String,
}

struct ValidatedTreePlan {
    dirs: Vec<CanonicalPath>,
    blobs: Vec<PlannedBlob>,
    symlinks: Vec<PlannedSymlink>,
}

impl ValidatedTreePlan {
    fn into_manifest(self, root_tree: TreeId) -> ProjectionManifest {
        let mut entries = Vec::with_capacity(self.blobs.len() + self.symlinks.len());
        for blob in self.blobs {
            entries.push((blob.path, blob.id, blob.size, blob.mode));
        }
        for sym in self.symlinks {
            entries.push((sym.path, sym.target_id, sym.size, FileMode::Symlink));
        }
        ProjectionManifest::new(root_tree, entries)
    }
}

fn capture_projection_baseline(
    proj_dir: &Path,
    manifest: &ProjectionManifest,
) -> Result<BaselineIndex, WorkspaceError> {
    Ok(capture_baseline_from_dir(proj_dir)?.into_projection_baseline(manifest))
}

async fn collect_manifest_from_cas(
    root_tree: TreeId,
    cas: &dyn CasStore,
) -> Result<ProjectionManifest, WorkspaceError> {
    let plan = collect_validated_tree_plan(root_tree, cas).await?;
    Ok(plan.into_manifest(root_tree))
}

async fn collect_validated_tree_plan(
    root_tree: TreeId,
    cas: &dyn CasStore,
) -> Result<ValidatedTreePlan, WorkspaceError> {
    let mut all_paths = Vec::new();
    let mut dirs = Vec::new();
    let mut blobs = Vec::new();
    let mut symlinks = Vec::new();
    let mut stack = vec![TraversalFrame {
        tree_id: root_tree,
        parent_rel: None,
        ancestors: vec![root_tree],
    }];

    while let Some(frame) = stack.pop() {
        let tree: Tree = cas.get_tree(&frame.tree_id).await?;
        for entry in tree.entries() {
            validate_segment(&entry.name)?;
            validate_entry_mode(entry)?;
            let rel_path = join_rel_path(frame.parent_rel.as_ref(), &entry.name)?;
            all_paths.push(rel_path.clone());

            match entry.kind {
                EntryKind::Tree { id } => {
                    dirs.push(rel_path.clone());
                    push_child_frame(&mut stack, &frame.ancestors, id, rel_path)?;
                }
                EntryKind::Blob { id, size } => {
                    blobs.push(PlannedBlob {
                        path: rel_path,
                        id,
                        size,
                        mode: entry.mode,
                    });
                }
                EntryKind::Symlink { target } => {
                    let bytes = cas.get_blob(&target).await?;
                    let target_str = parse_symlink_bytes(&rel_path, &bytes)?;
                    validate_symlink_target(&rel_path, target_str)?;
                    let size = u64::try_from(bytes.len()).map_err(|_| {
                        WorkspaceError::ManifestCorrupted("symlink target size overflow".to_owned())
                    })?;
                    symlinks.push(PlannedSymlink {
                        path: rel_path,
                        target_id: target,
                        size,
                        target_str: target_str.to_owned(),
                    });
                }
            }
        }
    }

    // Validate full-tree case-folding collisions and multi-hop symlink chains BEFORE touching disk.
    validate_tree_case_collisions(all_paths.iter())?;
    validate_planned_symlink_chains(&symlinks)?;

    Ok(ValidatedTreePlan {
        dirs,
        blobs,
        symlinks,
    })
}

fn validate_planned_symlink_chains(symlinks: &[PlannedSymlink]) -> Result<(), WorkspaceError> {
    let iter = symlinks
        .iter()
        .map(|sym| (&sym.path, sym.target_str.as_str()));
    validate_symlink_chains(iter).map_err(|err| match err {
        DvalinError::InvalidPath { path, reason } => {
            let target = symlinks
                .iter()
                .find(|sym| sym.path.as_str() == path)
                .map_or_else(|| path.clone(), |sym| sym.target_str.clone());
            WorkspaceError::SymlinkEscape {
                path,
                target,
                reason,
            }
        }
        other => WorkspaceError::Core(other),
    })
}

async fn write_tree_plan_to_dir(
    root_tree: TreeId,
    plan: ValidatedTreePlan,
    staging_dir: &Path,
    cas: &dyn CasStore,
) -> Result<(ProjectionManifest, BaselineIndex), WorkspaceError> {
    let mut entries = Vec::with_capacity(plan.blobs.len() + plan.symlinks.len());
    let mut baseline_entries = Vec::with_capacity(plan.blobs.len() + plan.symlinks.len());

    for dir_rel in plan.dirs {
        let abs_path = staging_dir.join(dir_rel.as_str());
        fs::create_dir_all(&abs_path)
            .map_err(|err| WorkspaceError::io_path("create projected dir", &abs_path, err))?;
    }

    for blob in plan.blobs {
        let abs_path = staging_dir.join(blob.path.as_str());
        let bytes = cas.get_blob(&blob.id).await?;
        let actual_size = u64::try_from(bytes.len())
            .map_err(|_| WorkspaceError::ManifestCorrupted("blob size overflow".to_owned()))?;
        if actual_size != blob.size {
            return Err(WorkspaceError::ManifestCorrupted(format!(
                "blob `{}` at `{}` size mismatch: tree recorded {} bytes, CAS returned {actual_size}",
                blob.id, blob.path, blob.size
            )));
        }
        let mtime_ns = write_projected_file(&abs_path, &bytes, blob.mode)?;
        baseline_entries.push(BaselineEntry {
            path: blob.path.clone(),
            size: blob.size,
            mtime_ns,
            is_symlink: false,
            ino: None,
            ctime_ns: None,
            mode_exec: blob.mode == FileMode::Executable,
            blob_id: Some(blob.id),
        });
        entries.push((blob.path, blob.id, blob.size, blob.mode));
    }

    for sym in plan.symlinks {
        let abs_path = staging_dir.join(sym.path.as_str());
        create_symlink(Path::new(&sym.target_str), &abs_path)?;
        let meta = fs::symlink_metadata(&abs_path)
            .map_err(|err| WorkspaceError::io_path("stat projected symlink", &abs_path, err))?;
        let mtime_ns = metadata_mtime_ns(&meta, &abs_path)?;
        baseline_entries.push(BaselineEntry {
            path: sym.path.clone(),
            size: meta.len(),
            mtime_ns,
            is_symlink: true,
            ino: None,
            ctime_ns: None,
            mode_exec: false,
            blob_id: Some(sym.target_id),
        });
        entries.push((sym.path, sym.target_id, sym.size, FileMode::Symlink));
    }

    let racy_cutoff_ns = Some(current_unix_ns());
    Ok((
        ProjectionManifest::new(root_tree, entries),
        BaselineIndex::with_racy_cutoff(baseline_entries, racy_cutoff_ns),
    ))
}

fn join_rel_path(
    parent: Option<&CanonicalPath>,
    segment: &str,
) -> Result<CanonicalPath, WorkspaceError> {
    match parent {
        Some(base) => Ok(base.join_segment(segment)?),
        None => Ok(CanonicalPath::parse(segment)?),
    }
}

fn validate_entry_mode(entry: &dvalin_core::TreeEntry) -> Result<(), WorkspaceError> {
    let valid = match entry.kind {
        EntryKind::Blob { .. } => matches!(entry.mode, FileMode::Regular | FileMode::Executable),
        EntryKind::Tree { .. } => matches!(entry.mode, FileMode::Directory),
        EntryKind::Symlink { .. } => matches!(entry.mode, FileMode::Symlink),
    };
    if !valid {
        return Err(DvalinError::InvalidTree(format!(
            "entry `{}` has incompatible mode {:?} for kind {:?}",
            entry.name, entry.mode, entry.kind
        ))
        .into());
    }
    Ok(())
}

fn push_child_frame(
    stack: &mut Vec<TraversalFrame>,
    ancestors: &[TreeId],
    child_id: TreeId,
    rel_path: CanonicalPath,
) -> Result<(), WorkspaceError> {
    if ancestors.len() >= MAX_TREE_DEPTH {
        return Err(DvalinError::InvalidTree(format!(
            "tree depth exceeds {MAX_TREE_DEPTH} at `{rel_path}`"
        ))
        .into());
    }
    if ancestors.contains(&child_id) {
        return Err(DvalinError::InvalidTree(format!(
            "cycle detected in tree at `{rel_path}` ({child_id})"
        ))
        .into());
    }
    let mut child_ancestors = Vec::with_capacity(ancestors.len() + 1);
    child_ancestors.extend_from_slice(ancestors);
    child_ancestors.push(child_id);
    stack.push(TraversalFrame {
        tree_id: child_id,
        parent_rel: Some(rel_path),
        ancestors: child_ancestors,
    });
    Ok(())
}

fn parse_symlink_bytes<'a>(
    rel_path: &CanonicalPath,
    bytes: &'a [u8],
) -> Result<&'a str, WorkspaceError> {
    std::str::from_utf8(bytes).map_err(|err| WorkspaceError::SymlinkEscape {
        path: rel_path.to_string(),
        target: String::from_utf8_lossy(bytes).into_owned(),
        reason: format!("symlink target is not valid UTF-8: {err}"),
    })
}

fn write_projected_file(
    abs_path: &Path,
    bytes: &[u8],
    mode: FileMode,
) -> Result<i128, WorkspaceError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(abs_path)
        .map_err(|err| WorkspaceError::io_path("create projected file", abs_path, err))?;
    file.write_all(bytes)
        .map_err(|err| WorkspaceError::io_path("write projected file", abs_path, err))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bits = match mode {
            FileMode::Regular => 0o644,
            FileMode::Executable | FileMode::Directory => 0o755,
            FileMode::Symlink => 0o777,
        };
        file.set_permissions(fs::Permissions::from_mode(bits))
            .map_err(|err| {
                WorkspaceError::io_path("set projected file permissions", abs_path, err)
            })?;
    }

    #[cfg(not(unix))]
    let _ = mode;

    let meta = file
        .metadata()
        .map_err(|err| WorkspaceError::io_path("stat projected file", abs_path, err))?;
    metadata_mtime_ns(&meta, abs_path)
}
