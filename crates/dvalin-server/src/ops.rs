//! Operational observability (`Prometheus` `/metrics`) and online `CAS` GC root discovery.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dvalin_cas::{GcConfig, GcReport, GcRoots, LocalNvmeCas, collect_garbage};
use dvalin_core::{BlobId, ChangesetId, MetadataStore, ObjectId, RepoId, TreeId, WalSeq};
use dvalin_store::SqliteMetadataStore;
use serde::{Deserialize, Serialize};

use crate::error::ServerError;

const DEFAULT_WAL_WINDOW: u64 = 64;
const DEFAULT_MIN_AGE_SECS: u64 = 3600;
const AUDIT_SCAN_PAGE_SIZE: usize = 512;

/// Thread-safe lock-free operational metrics exported at `GET /metrics` in Prometheus text format.
#[derive(Debug, Default)]
pub struct ServerMetrics {
    /// Total `CAS` object lookups/reads served as hits.
    pub cas_hits_total: AtomicU64,
    /// Total `CAS` object lookups/reads resulting in misses.
    pub cas_misses_total: AtomicU64,
    /// Total HTTP requests handled by the `dvalind` router.
    pub http_requests_total: AtomicU64,
    /// Total successful `VCS` commits (`POST /v1/vcs/commit`).
    pub vcs_commits_total: AtomicU64,
    /// Total successful `VCS` lands (`POST /v1/vcs/land`).
    pub vcs_lands_total: AtomicU64,
    /// Total `VCS` conflicts encountered across commit, merge, rebase, and land.
    pub vcs_conflicts_total: AtomicU64,
    /// `p95` Copy-on-Write workspace setup latency reported in microseconds.
    pub workspace_setup_p95_micros: AtomicU64,
    /// `CI` Merkle affected prune ratio scaled in parts-per-million (`0..=1_000_000`).
    pub ci_prune_ratio_ppm: AtomicU64,
    /// Current forge worker queue depth gauge.
    pub forge_queue_depth: AtomicU64,
}

impl ServerMetrics {
    /// Creates a zero-initialized [`ServerMetrics`] instance.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cas_hits_total: AtomicU64::new(0),
            cas_misses_total: AtomicU64::new(0),
            http_requests_total: AtomicU64::new(0),
            vcs_commits_total: AtomicU64::new(0),
            vcs_lands_total: AtomicU64::new(0),
            vcs_conflicts_total: AtomicU64::new(0),
            workspace_setup_p95_micros: AtomicU64::new(0),
            ci_prune_ratio_ppm: AtomicU64::new(0),
            forge_queue_depth: AtomicU64::new(0),
        }
    }

    /// Increments `http_requests_total` by `1`.
    pub fn inc_http_requests(&self) {
        self.http_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Adds `count` to `cas_hits_total`.
    pub fn add_cas_hits(&self, count: u64) {
        self.cas_hits_total.fetch_add(count, Ordering::Relaxed);
    }

    /// Adds `count` to `cas_misses_total`.
    pub fn add_cas_misses(&self, count: u64) {
        self.cas_misses_total.fetch_add(count, Ordering::Relaxed);
    }

    /// Increments `vcs_commits_total` by `1`.
    pub fn inc_vcs_commits(&self) {
        self.vcs_commits_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments `vcs_lands_total` by `1`.
    pub fn inc_vcs_lands(&self) {
        self.vcs_lands_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments `vcs_conflicts_total` by `1`.
    pub fn inc_vcs_conflicts(&self) {
        self.vcs_conflicts_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Updates `workspace_setup_p95_micros`.
    pub fn set_workspace_setup_p95_micros(&self, micros: u64) {
        self.workspace_setup_p95_micros
            .store(micros, Ordering::Relaxed);
    }

    /// Updates `ci_prune_ratio_ppm` (clamped at `1_000_000` ppm = `1.0`).
    pub fn set_ci_prune_ratio_ppm(&self, ppm: u64) {
        self.ci_prune_ratio_ppm
            .store(ppm.min(1_000_000), Ordering::Relaxed);
    }

    /// Updates `forge_queue_depth`.
    pub fn set_forge_queue_depth(&self, depth: u64) {
        self.forge_queue_depth.store(depth, Ordering::Relaxed);
    }

    /// Renders all counters and gauges in Prometheus text exposition format (`version=0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let cas_hits = self.cas_hits_total.load(Ordering::Relaxed);
        let cas_misses = self.cas_misses_total.load(Ordering::Relaxed);
        let http_requests = self.http_requests_total.load(Ordering::Relaxed);
        let vcs_commits = self.vcs_commits_total.load(Ordering::Relaxed);
        let vcs_lands = self.vcs_lands_total.load(Ordering::Relaxed);
        let vcs_conflicts = self.vcs_conflicts_total.load(Ordering::Relaxed);
        let ws_p95_us = self.workspace_setup_p95_micros.load(Ordering::Relaxed);
        let prune_ppm = self.ci_prune_ratio_ppm.load(Ordering::Relaxed);
        let queue_depth = self.forge_queue_depth.load(Ordering::Relaxed);

        let total_cas = u128::from(cas_hits).saturating_add(u128::from(cas_misses));
        let hit_ratio_ppm: u64 = (u128::from(cas_hits) * 1_000_000)
            .checked_div(total_cas)
            .map_or(0, |scaled| u64::try_from(scaled).unwrap_or(1_000_000));
        let hit_whole = hit_ratio_ppm / 1_000_000;
        let hit_frac = hit_ratio_ppm % 1_000_000;

        let ws_ms_whole = ws_p95_us / 1_000;
        let ws_ms_frac = ws_p95_us % 1_000;

        let prune_whole = prune_ppm / 1_000_000;
        let prune_frac = prune_ppm % 1_000_000;

        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP dvalin_cas_hits_total Total CAS object lookups served as hits."
        );
        let _ = writeln!(out, "# TYPE dvalin_cas_hits_total counter");
        let _ = writeln!(out, "dvalin_cas_hits_total {cas_hits}");

        let _ = writeln!(
            out,
            "# HELP dvalin_cas_misses_total Total CAS object lookups resulting in misses."
        );
        let _ = writeln!(out, "# TYPE dvalin_cas_misses_total counter");
        let _ = writeln!(out, "dvalin_cas_misses_total {cas_misses}");

        let _ = writeln!(
            out,
            "# HELP dvalin_cas_hit_ratio Ratio of CAS hits over total CAS lookups."
        );
        let _ = writeln!(out, "# TYPE dvalin_cas_hit_ratio gauge");
        let _ = writeln!(out, "dvalin_cas_hit_ratio {hit_whole}.{hit_frac:06}");

        let _ = writeln!(
            out,
            "# HELP dvalin_http_requests_total Total HTTP requests handled by dvalind."
        );
        let _ = writeln!(out, "# TYPE dvalin_http_requests_total counter");
        let _ = writeln!(out, "dvalin_http_requests_total {http_requests}");

        let _ = writeln!(
            out,
            "# HELP dvalin_vcs_commits_total Total successful VCS commit operations."
        );
        let _ = writeln!(out, "# TYPE dvalin_vcs_commits_total counter");
        let _ = writeln!(out, "dvalin_vcs_commits_total {vcs_commits}");

        let _ = writeln!(
            out,
            "# HELP dvalin_vcs_lands_total Total successful VCS land operations."
        );
        let _ = writeln!(out, "# TYPE dvalin_vcs_lands_total counter");
        let _ = writeln!(out, "dvalin_vcs_lands_total {vcs_lands}");

        let _ = writeln!(
            out,
            "# HELP dvalin_vcs_conflicts_total Total VCS conflict outcomes encountered."
        );
        let _ = writeln!(out, "# TYPE dvalin_vcs_conflicts_total counter");
        let _ = writeln!(out, "dvalin_vcs_conflicts_total {vcs_conflicts}");

        let _ = writeln!(
            out,
            "# HELP dvalin_workspace_setup_p95_ms p95 Copy-on-Write workspace setup latency in milliseconds."
        );
        let _ = writeln!(out, "# TYPE dvalin_workspace_setup_p95_ms gauge");
        let _ = writeln!(
            out,
            "dvalin_workspace_setup_p95_ms {ws_ms_whole}.{ws_ms_frac:03}"
        );

        let _ = writeln!(
            out,
            "# HELP dvalin_ci_prune_ratio Fraction of CI targets pruned by Merkle affected analysis."
        );
        let _ = writeln!(out, "# TYPE dvalin_ci_prune_ratio gauge");
        let _ = writeln!(out, "dvalin_ci_prune_ratio {prune_whole}.{prune_frac:06}");

        let _ = writeln!(
            out,
            "# HELP dvalin_forge_queue_depth Current depth of the forge execution queue."
        );
        let _ = writeln!(out, "# TYPE dvalin_forge_queue_depth gauge");
        let _ = writeln!(out, "dvalin_forge_queue_depth {queue_depth}");

        out
    }
}

/// Policy configuration governing online `CAS` GC root discovery and sweep safety.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPolicyConfig {
    /// Number of recent changesets in the metadata WAL whose trees are unconditionally pinned.
    pub recent_wal_window: u64,
    /// Minimum age grace window before unreachable `CAS` files may be deleted.
    pub min_age: Duration,
    /// When `true`, computes and reports GC statistics without deleting `CAS` files.
    pub dry_run: bool,
    /// Optional Forge Action Cache root directory (`<cache_dir>/actions/**/**/*.json`) to pin.
    pub action_cache_dir: Option<PathBuf>,
}

impl Default for GcPolicyConfig {
    fn default() -> Self {
        Self {
            recent_wal_window: DEFAULT_WAL_WINDOW,
            min_age: Duration::from_secs(DEFAULT_MIN_AGE_SECS),
            dry_run: false,
            action_cache_dir: None,
        }
    }
}

impl GcPolicyConfig {
    /// Creates a [`GcPolicyConfig`] with explicit parameters.
    #[must_use]
    pub const fn new(
        recent_wal_window: u64,
        min_age: Duration,
        dry_run: bool,
        action_cache_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            recent_wal_window,
            min_age,
            dry_run,
            action_cache_dir,
        }
    }
}

#[derive(Deserialize)]
struct ActionOutputPin {
    blob: BlobId,
}

#[derive(Deserialize)]
struct ActionResultPin {
    stdout_blob: BlobId,
    stderr_blob: BlobId,
    #[serde(default)]
    artifact_tree: Option<TreeId>,
    #[serde(default)]
    outputs: Vec<ActionOutputPin>,
}

fn collect_action_cache_pins_blocking(
    cache_dir: &Path,
) -> Result<(Vec<TreeId>, Vec<ObjectId>), ServerError> {
    let actions_dir = cache_dir.join("actions");
    if !actions_dir.exists() {
        return Ok((Vec::new(), Vec::new()));
    }

    let mut trees = BTreeSet::new();
    let mut objects = BTreeSet::new();
    let mut dirs = vec![actions_dir];

    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(iter) => iter,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(ServerError::Io(err)),
        };

        for entry_res in entries {
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(ServerError::Io(err)),
            };
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(ServerError::Io(err)),
            };
            let path = entry.path();
            if file_type.is_dir() {
                dirs.push(path);
            } else if file_type.is_file()
                && path.extension().and_then(|ext| ext.to_str()) == Some("json")
            {
                let bytes = match fs::read(&path) {
                    Ok(raw) => raw,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(ServerError::Io(err)),
                };
                let parsed: ActionResultPin = serde_json::from_slice(&bytes).map_err(|err| {
                    ServerError::Internal(format!(
                        "failed to parse action cache index `{}` during GC: {err}",
                        path.display()
                    ))
                })?;
                objects.insert(ObjectId::Blob(parsed.stdout_blob));
                objects.insert(ObjectId::Blob(parsed.stderr_blob));
                if let Some(tree_id) = parsed.artifact_tree {
                    trees.insert(tree_id);
                }
                for output in parsed.outputs {
                    objects.insert(ObjectId::Blob(output.blob));
                }
            }
        }
    }

    Ok((trees.into_iter().collect(), objects.into_iter().collect()))
}

fn extract_audit_changeset_id(action: &str, detail_json: &str) -> Option<ChangesetId> {
    if !matches!(
        action,
        "vcs.commit" | "vcs.merge" | "vcs.rebase" | "vcs.land"
    ) {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(detail_json).ok()?;
    for field in ["changeset", "head", "candidate"] {
        if let Some(hex) = val.get(field).and_then(serde_json::Value::as_str)
            && let Ok(id) = ChangesetId::from_hex(hex)
        {
            return Some(id);
        }
    }
    None
}

async fn scan_audit_repos_and_recent_commits(
    store: &dyn MetadataStore,
    wal_window: usize,
) -> Result<(BTreeSet<RepoId>, VecDeque<(RepoId, ChangesetId)>), ServerError> {
    let mut repos = BTreeSet::new();
    let mut recent = VecDeque::with_capacity(wal_window.min(1024));
    let mut after_seq: Option<WalSeq> = None;

    loop {
        let events = store
            .list_audit_events(None, after_seq, AUDIT_SCAN_PAGE_SIZE)
            .await?;
        if events.is_empty() {
            break;
        }
        let count = events.len();
        for event in events {
            after_seq = Some(event.seq);
            if let Some(repo) = event.repo {
                repos.insert(repo.clone());
                if wal_window > 0
                    && let Some(cs_id) =
                        extract_audit_changeset_id(&event.action, &event.detail_json)
                {
                    if recent.len() == wal_window {
                        let _ = recent.pop_front();
                    }
                    recent.push_back((repo, cs_id));
                }
            }
        }
        if count < AUDIT_SCAN_PAGE_SIZE {
            break;
        }
    }

    Ok((repos, recent))
}

async fn walk_changeset_trees(
    store: &dyn MetadataStore,
    seeds: Vec<(RepoId, ChangesetId)>,
    root_trees: &mut BTreeSet<TreeId>,
) -> Result<(), ServerError> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::from(seeds);

    while let Some((repo, cs_id)) = queue.pop_front() {
        if !visited.insert((repo.clone(), cs_id)) {
            continue;
        }
        let Some(stored) = store.get_changeset(&repo, &cs_id).await? else {
            continue;
        };
        root_trees.insert(stored.changeset.tree);
        for parent in stored.changeset.parents {
            if !visited.contains(&(repo.clone(), parent)) {
                queue.push_back((repo.clone(), parent));
            }
        }
    }

    Ok(())
}

/// Discovers reachable `CAS` [`GcRoots`] across all repositories visible in `store` and any
/// configured Forge Action Cache directory.
///
/// Discovers repositories from `audit_log` via `MetadataStore::list_audit_events`, walks active
/// ref heads and workspace lease bases through their parent changeset DAGs, preserves the most
/// recent `policy.recent_wal_window` audit-logged changesets, and pins `stdout_blob`,
/// `stderr_blob`, `artifact_tree`, and `outputs[*].blob` from `<cache_dir>/actions/**/**/*.json`.
///
/// # Errors
///
/// Returns [`ServerError`] if querying `store` fails or Action Cache index JSON files cannot be
/// read or parsed.
pub async fn collect_reachable_roots(
    store: &dyn MetadataStore,
    policy: &GcPolicyConfig,
) -> Result<GcRoots, ServerError> {
    collect_reachable_roots_for_repos(store, &[], policy).await
}

/// Discovers reachable `CAS` [`GcRoots`] across `repos` (plus any repositories observed in
/// `audit_log`) and any configured Forge Action Cache directory.
///
/// # Errors
///
/// Returns [`ServerError`] if querying `store` fails or Action Cache index JSON files cannot be
/// read or parsed.
pub async fn collect_reachable_roots_for_repos(
    store: &dyn MetadataStore,
    repos: &[RepoId],
    policy: &GcPolicyConfig,
) -> Result<GcRoots, ServerError> {
    let wal_window = usize::try_from(policy.recent_wal_window).unwrap_or(usize::MAX);
    let (mut repo_set, recent_audit_commits) =
        scan_audit_repos_and_recent_commits(store, wal_window).await?;
    for repo in repos {
        repo_set.insert(repo.clone());
    }

    let mut dag_seeds = Vec::new();
    for repo in &repo_set {
        for ref_rec in store.list_refs(repo).await? {
            dag_seeds.push((repo.clone(), ref_rec.target));
        }
        for lease in store.list_workspace_leases(repo).await? {
            dag_seeds.push((repo.clone(), lease.base_changeset));
        }
    }

    let mut root_trees = BTreeSet::new();
    walk_changeset_trees(store, dag_seeds, &mut root_trees).await?;

    for (repo, cs_id) in recent_audit_commits {
        if let Some(stored) = store.get_changeset(&repo, &cs_id).await? {
            root_trees.insert(stored.changeset.tree);
        }
    }

    let mut pinned_objects = BTreeSet::new();
    if let Some(cache_dir) = &policy.action_cache_dir {
        let dir = cache_dir.clone();
        let (ac_trees, ac_objs) =
            tokio::task::spawn_blocking(move || collect_action_cache_pins_blocking(&dir))
                .await
                .map_err(|err| {
                    ServerError::Internal(format!("action cache GC scan task failed: {err}"))
                })??;
        root_trees.extend(ac_trees);
        pinned_objects.extend(ac_objs);
    }

    Ok(GcRoots {
        root_trees: root_trees.into_iter().collect(),
        pinned_objects: pinned_objects.into_iter().collect(),
    })
}

/// Runs online mark-and-sweep `CAS` garbage collection backed by a live [`SqliteMetadataStore`].
///
/// When `repos` is empty, automatically discovers all repositories present in `refs`, `changesets`,
/// and `workspaces` via [`SqliteMetadataStore::list_repos`]. Also preserves the most recent
/// `policy.recent_wal_window` changesets directly from the `SQLite` `changesets` WAL table in
/// addition to ref history, active workspace leases, and Action Cache index pins.
///
/// Destructive sweeps (`!policy.dry_run`) against the shared global `CAS` require scanning all
/// repositories (`repos.is_empty()`).
///
/// # Errors
///
/// Returns [`ServerError::InvalidRequest`] if a destructive (`!policy.dry_run`) sweep is invoked
/// with a non-empty `repos` subset, or propagates metadata query, Action Cache scan, or `CAS`
/// garbage collection errors as [`ServerError`].
pub async fn run_online_gc(
    cas: &LocalNvmeCas,
    store: &SqliteMetadataStore,
    repos: &[RepoId],
    policy: &GcPolicyConfig,
) -> Result<GcReport, ServerError> {
    if !policy.dry_run && !repos.is_empty() {
        return Err(ServerError::InvalidRequest(
            "destructive online GC against the global shared CAS cannot target a partial `repos` subset; pass empty `repos` (or set `dry_run = true`)"
                .to_owned(),
        ));
    }
    let target_repos = if repos.is_empty() {
        store.list_repos().await?
    } else {
        repos.to_vec()
    };

    let mut roots = collect_reachable_roots_for_repos(store, &target_repos, policy).await?;

    let wal_limit = usize::try_from(policy.recent_wal_window).unwrap_or(usize::MAX);
    let recent_wal = store.recent_changesets(None, wal_limit).await?;
    let mut tree_set: BTreeSet<TreeId> = roots.root_trees.into_iter().collect();
    let repo_filter: Option<BTreeSet<&RepoId>> = if repos.is_empty() {
        None
    } else {
        Some(repos.iter().collect())
    };
    for stored in recent_wal {
        if let Some(filter) = &repo_filter
            && !filter.contains(&stored.changeset.repo)
        {
            continue;
        }
        tree_set.insert(stored.changeset.tree);
    }
    roots.root_trees = tree_set.into_iter().collect();

    let gc_cfg = GcConfig::new(policy.min_age, policy.dry_run);
    let report = collect_garbage(cas, &roots, &gc_cfg).await?;
    Ok(report)
}
