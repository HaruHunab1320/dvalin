//! Online mark-and-sweep garbage collection for [`LocalNvmeCas`].
//!
//! Collects reachable [`Tree`] and [`BlobId`](dvalin_core::BlobId) objects from root trees and
//! explicitly pinned objects, then sweeps unreachable sharded files outside `<root>/tmp` that are
//! older than [`GcConfig::min_age`] so concurrent in-flight writers are never deleted.

use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use dvalin_core::{BlobId, CasStore, DvalinError, EntryKind, ObjectId, TreeId};
use serde::{Deserialize, Serialize};

use crate::error::{CasError, Result};
use crate::local::LocalNvmeCas;

const DEFAULT_GC_MIN_AGE_SECS: u64 = 3600;

/// Configuration for [`collect_garbage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcConfig {
    /// Minimum file modification age required before an unreachable CAS object may be deleted.
    ///
    /// Acts as an online safety grace window protecting concurrent writers whose newly written
    /// objects have not yet been linked into a committed changeset or ref.
    pub min_age: Duration,
    /// When `true`, scans and reports eligible deletions without removing files or clearing cache.
    pub dry_run: bool,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            min_age: Duration::from_secs(DEFAULT_GC_MIN_AGE_SECS),
            dry_run: false,
        }
    }
}

impl GcConfig {
    /// Creates a [`GcConfig`] with `min_age` grace window and `dry_run` flag.
    #[must_use]
    pub const fn new(min_age: Duration, dry_run: bool) -> Self {
        Self { min_age, dry_run }
    }
}

/// Root trees and pinned objects treated as live during [`collect_garbage`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcRoots {
    /// Root directory [`TreeId`] values whose full transitive closure must be preserved.
    pub root_trees: Vec<TreeId>,
    /// Individual [`ObjectId`] values (blobs or trees) that must be preserved.
    pub pinned_objects: Vec<ObjectId>,
}

impl GcRoots {
    /// Creates an empty [`GcRoots`] set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Summary metrics emitted by [`collect_garbage`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    /// Total distinct [`ObjectId`]s marked reachable from [`GcRoots`].
    pub reachable_objects: u64,
    /// Total valid sharded object files inspected under `blobs/` and `trees/`.
    pub scanned_objects: u64,
    /// Number of eligible unreachable objects deleted (or that would be deleted in `dry_run` mode).
    pub deleted_objects: u64,
    /// Total compressed on-disk bytes reclaimed (or reclaimable in `dry_run` mode).
    pub reclaimed_bytes: u64,
    /// Number of unreachable objects skipped because their age was less than [`GcConfig::min_age`].
    pub skipped_recent_objects: u64,
    /// Whether this run was executed in dry-run mode without mutating disk state.
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShardKind {
    Blob,
    Tree,
}

fn map_core_error(err: DvalinError) -> CasError {
    match err {
        DvalinError::NotFound { entity, key } => CasError::NotFound { entity, key },
        DvalinError::HashMismatch { expected, actual } => {
            CasError::HashMismatch { expected, actual }
        }
        other => CasError::Core(other),
    }
}

async fn mark_reachable_objects(cas: &LocalNvmeCas, roots: &GcRoots) -> Result<HashSet<ObjectId>> {
    let mut reachable = HashSet::new();
    let mut visited_trees = HashSet::new();
    let mut queue = VecDeque::new();

    for &tree_id in &roots.root_trees {
        queue.push_back(tree_id);
    }

    for &obj_id in &roots.pinned_objects {
        reachable.insert(obj_id);
        if let ObjectId::Tree(tree_id) = obj_id {
            queue.push_back(tree_id);
        }
    }

    while let Some(tree_id) = queue.pop_front() {
        if !visited_trees.insert(tree_id) {
            continue;
        }
        reachable.insert(ObjectId::Tree(tree_id));

        let tree = cas.get_tree(&tree_id).await.map_err(map_core_error)?;
        for entry in tree.entries() {
            match entry.kind {
                EntryKind::Blob { id, .. } | EntryKind::Symlink { target: id } => {
                    reachable.insert(ObjectId::Blob(id));
                }
                EntryKind::Tree { id } => {
                    reachable.insert(ObjectId::Tree(id));
                    if !visited_trees.contains(&id) {
                        queue.push_back(id);
                    }
                }
            }
        }
    }

    Ok(reachable)
}

fn parse_shard_object_id(kind: ShardKind, path: &Path) -> Option<ObjectId> {
    let file_name = path.file_name()?.to_str()?;
    let hex = file_name.strip_suffix(".zst")?;
    match kind {
        ShardKind::Blob => BlobId::from_hex(hex).ok().map(ObjectId::Blob),
        ShardKind::Tree => TreeId::from_hex(hex).ok().map(ObjectId::Tree),
    }
}

fn collect_shard_files(root_dir: &Path, kind: ShardKind) -> Result<Vec<(PathBuf, ObjectId)>> {
    let kind_dir = match kind {
        ShardKind::Blob => root_dir.join("blobs"),
        ShardKind::Tree => root_dir.join("trees"),
    };
    if !kind_dir.exists() {
        return Ok(Vec::new());
    }

    let mut files = Vec::new();
    let mut dirs = vec![kind_dir];
    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(iter) => iter,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(CasError::Io(err)),
        };

        for entry_res in entries {
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(CasError::Io(err)),
            };
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(CasError::Io(err)),
            };
            let path = entry.path();
            if file_type.is_dir() {
                dirs.push(path);
            } else if file_type.is_file()
                && let Some(obj_id) = parse_shard_object_id(kind, &path)
            {
                files.push((path, obj_id));
            }
        }
    }

    Ok(files)
}

fn sweep_shard_dir(
    root_dir: &Path,
    kind: ShardKind,
    reachable: &HashSet<ObjectId>,
    config: &GcConfig,
    now: SystemTime,
    report: &mut GcReport,
) -> Result<()> {
    let files = collect_shard_files(root_dir, kind)?;
    for (path, obj_id) in files {
        report.scanned_objects = report.scanned_objects.saturating_add(1);
        if reachable.contains(&obj_id) {
            continue;
        }

        let metadata = match File::open(&path).and_then(|file| file.metadata()) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(CasError::Io(err)),
        };
        let modified = metadata.modified()?;
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if !config.min_age.is_zero() && age < config.min_age {
            report.skipped_recent_objects = report.skipped_recent_objects.saturating_add(1);
            continue;
        }

        let file_len = metadata.len();
        if config.dry_run {
            report.deleted_objects = report.deleted_objects.saturating_add(1);
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(file_len);
            continue;
        }

        match fs::remove_file(&path) {
            Ok(()) => {
                report.deleted_objects = report.deleted_objects.saturating_add(1);
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(file_len);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(CasError::Io(err)),
        }
    }

    Ok(())
}

/// Runs online mark-and-sweep garbage collection over `cas` preserving all objects reachable from
/// `roots` and all files younger than [`GcConfig::min_age`].
///
/// Never inspects `<cas_root>/tmp`, ignores malformed filenames under `blobs/` and `trees/`, and
/// clears the in-memory hot cache after deleting objects so stale cached entries are not served.
///
/// # Errors
///
/// Returns [`CasError::NotFound`] or [`CasError::HashMismatch`] if a reachable directory [`Tree`]
/// cannot be read or verified during the mark phase, or [`CasError::Io`] if scanning or deleting
/// shard files fails.
pub async fn collect_garbage(
    cas: &LocalNvmeCas,
    roots: &GcRoots,
    config: &GcConfig,
) -> Result<GcReport> {
    let reachable = mark_reachable_objects(cas, roots).await?;
    let reachable_count = u64::try_from(reachable.len()).unwrap_or(u64::MAX);

    let root_dir = cas.config().root_dir.clone();
    let cfg = config.clone();

    let report = tokio::task::spawn_blocking(move || {
        let now = SystemTime::now();
        let mut report = GcReport {
            reachable_objects: reachable_count,
            scanned_objects: 0,
            deleted_objects: 0,
            reclaimed_bytes: 0,
            skipped_recent_objects: 0,
            dry_run: cfg.dry_run,
        };

        sweep_shard_dir(
            &root_dir,
            ShardKind::Blob,
            &reachable,
            &cfg,
            now,
            &mut report,
        )?;
        sweep_shard_dir(
            &root_dir,
            ShardKind::Tree,
            &reachable,
            &cfg,
            now,
            &mut report,
        )?;
        Ok::<GcReport, CasError>(report)
    })
    .await
    .map_err(|err| CasError::Io(io::Error::other(format!("GC sweep task failed: {err}"))))??;

    if !config.dry_run && report.deleted_objects > 0 {
        cas.clear_cache();
    }

    Ok(report)
}
