//! Multi-agent chaos and load simulator engine for `dvalind` and `dvalin-workspace`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_cli::{
    DvalinClient, DvalinClientConfig, decode_frames_into_cas, encode_objects_as_frames,
};
use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CapabilityScope, CasStore, ChangesetId, DeltaKind,
    DirtyEntryKind, EntryKind, FileMode, LeafEntry, LeafKind, MaterializeRequest, MetadataStore,
    ObjectId, PathDelta, Permission, RefName, RepoId, Tree, TreeId, WorkspaceHandle, WorkspaceId,
    WorkspaceProvider, build_merkle_tree,
};
use dvalin_proto::v1::{
    AffectedPathsRequest, ApiErrorCode, CommitRequest, DiffChangesetsRequest, GetBatchRequest,
    HasManyRequest, LandRequest, LandResponse, ListTreeRequest, ObjectEncoding, PathConflictKind,
    ReadFileRequest,
};
use dvalin_server::{
    AuthVerifier, Ed25519Keypair, ServerHandle, ServerState, build_and_persist_snapshot,
    commit_changeset, current_epoch_ms, encode_bearer_token, ensure_rustls_provider,
    generate_keypair, generate_self_signed_tls, load_rustls_server_config, mint_scoped_token,
};
use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};
use dvalin_workspace::{LocalWorkspaceConfig, LocalWorkspaceProvider};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::{LatencySummary, SimConfig, SimError, SimReport};

const CAS_SYNC_BATCH_SIZE: usize = 128;
const MAX_CLIENT_LAND_RETRIES: usize = 48;
const CONFLICT_PATH_STR: &str = "shared/conflict.txt";
const CONFLICT_GENESIS_BODY: &[u8] = b"line1\nconflict-slot=genesis-v0\nline3\n";
const CONFLICT_BASE_BODY: &[u8] = b"line1\nconflict-slot=base-v0\nline3\n";
const CONFLICT_WINNER_BODY: &[u8] = b"line1\nconflict-slot=winner-v1\nline3\n";

struct SimHarness {
    _dir: tempfile::TempDir,
    server_cas: Arc<LocalNvmeCas>,
    client_cas: Arc<LocalNvmeCas>,
    shared_provider: Arc<LocalWorkspaceProvider>,
    ws_cache_dir: PathBuf,
    ws_root_dir: PathBuf,
    ca_cert_path: Option<PathBuf>,
    issuer: Ed25519Keypair,
    repo: RepoId,
    main_ref: RefName,
    server: ServerHandle,
    store: Arc<SqliteMetadataStore>,
}

struct SeededRepo {
    genesis_cs: ChangesetId,
    initial_cs: ChangesetId,
    main_head_cs: ChangesetId,
    main_root_tree: TreeId,
    num_modules: usize,
    sample_query_path: CanonicalPath,
    expected_baseline: BTreeMap<CanonicalPath, (BlobId, Vec<u8>)>,
}

struct AgentContext {
    agent_idx: usize,
    seed: u64,
    rounds_per_agent: usize,
    conflict_probability: f64,
    sparse_checkouts: bool,
    base_url: String,
    ca_cert_path: Option<PathBuf>,
    bearer: String,
    actor: ActorId,
    repo: RepoId,
    main_ref: RefName,
    ws_cache_dir: PathBuf,
    ws_root_dir: PathBuf,
    shared_provider: Arc<LocalWorkspaceProvider>,
    client_cas: Arc<LocalNvmeCas>,
    land_gate: Arc<Semaphore>,
    genesis_cs: ChangesetId,
    conflict_base_cs: ChangesetId,
    conflict_base_tree: TreeId,
    initial_head_cs: ChangesetId,
    initial_root_tree: TreeId,
    num_modules: usize,
    sample_query_path: CanonicalPath,
}

#[derive(Default)]
struct AgentStats {
    workspace_setup_ms: Vec<f64>,
    status_checks: u64,
    checkout_free_queries: u64,
    commits_attempted: u64,
    lands_succeeded: u64,
    conflicts_expected_and_observed: u64,
    client_restarts: u64,
    committed_entries: Vec<(CanonicalPath, BlobId, Vec<u8>)>,
}

/// Runs a deterministic local multi-agent chaos and load simulation against an in-process
/// `dvalind` daemon and shared `LocalNvmeCas` + `LocalWorkspaceProvider`.
///
/// Exercises:
/// - Concurrent `Ed25519`-authenticated `HTTP/2` clients (with optional self-signed `rustls` `TLS`)
/// - Sparse `CoW` checkouts (`LocalWorkspaceProvider`) reusing warm `CAS` and shared projections
/// - Checkout-free queries (`read_file`, `list_tree`, `diff_changesets`, `affected_paths`)
/// - Concurrent non-overlapping commits and optimistic `land` auto-merges with zero lost writes
/// - Forced 3-way conflict storms asserting `LandResponse::Conflicts`
/// - Simulated mid-run client and workspace provider restarts
/// - End-of-run `BLAKE3` verification of the full `refs/heads/main` Merkle root and ledger
///
/// # Errors
///
/// Returns [`SimError::InvalidConfig`] if `cfg` fails validation, [`SimError::InvariantViolation`]
/// if a forced conflict silently lands or an agent task detects corruption, or propagates underlying
/// `CAS`, store, server, client, or workspace errors.
pub async fn run_simulation(cfg: SimConfig) -> Result<SimReport, SimError> {
    cfg.validate()?;
    let run_start = Instant::now();

    let mut master_rng = ChaCha8Rng::seed_from_u64(cfg.seed);
    let agent_seeds: Vec<u64> = (0..cfg.agent_count).map(|_| master_rng.random()).collect();

    let harness = boot_sim_harness(&cfg).await?;
    let seeded = seed_initial_repo(&harness, &cfg).await?;
    warm_client_cas(&harness, &seeded).await?;

    let conflict_base_tree = harness
        .store
        .get_changeset(&harness.repo, &seeded.initial_cs)
        .await?
        .ok_or_else(|| SimError::InvariantViolation("seeded conflict_base_cs missing".to_owned()))?
        .changeset
        .tree;

    let join_set = spawn_agent_tasks(&harness, &seeded, &cfg, &agent_seeds, conflict_base_tree)?;
    let aggregate = collect_agent_results(join_set).await?;

    let (merkle_root_verified, lost_commits) = verify_final_main_state(
        &harness,
        &seeded.expected_baseline,
        &aggregate.committed_entries,
    )
    .await?;

    let cas_summary = aggregate_cas_stats(harness.server_cas.stats(), harness.client_cas.stats());

    let workspace_materializations = u64::try_from(aggregate.workspace_setup_ms.len()).unwrap_or(0);
    let workspace_setup_latency = LatencySummary::from_samples_ms(&aggregate.workspace_setup_ms);
    let total_operations = workspace_materializations
        .saturating_add(aggregate.status_checks)
        .saturating_add(aggregate.checkout_free_queries)
        .saturating_add(aggregate.commits_attempted)
        .saturating_add(aggregate.lands_succeeded)
        .saturating_add(aggregate.conflicts_expected_and_observed)
        .saturating_add(aggregate.client_restarts);

    harness.server.shutdown().await?;

    let elapsed_ms = run_start.elapsed().as_secs_f64() * 1000.0;
    let elapsed_secs = (elapsed_ms / 1000.0).max(1e-9);
    #[allow(clippy::cast_precision_loss)]
    let merges_per_sec = (aggregate.lands_succeeded as f64) / elapsed_secs;

    Ok(SimReport {
        seed: cfg.seed,
        agent_count: cfg.agent_count,
        total_operations,
        workspace_materializations,
        workspace_setup_latency,
        cas_ram_hits: cas_summary.ram_hits,
        cas_disk_hits: cas_summary.disk_hits,
        cas_hits: cas_summary.total_hits,
        cas_misses: cas_summary.misses,
        cas_hit_rate: cas_summary.ram_hit_rate,
        checkout_free_queries: aggregate.checkout_free_queries,
        commits_attempted: aggregate.commits_attempted,
        lands_succeeded: aggregate.lands_succeeded,
        conflicts_expected_and_observed: aggregate.conflicts_expected_and_observed,
        client_restarts: aggregate.client_restarts,
        lost_commits,
        merkle_root_verified,
        elapsed_ms,
        merges_per_sec,
    })
}

fn spawn_agent_tasks(
    harness: &SimHarness,
    seeded: &SeededRepo,
    cfg: &SimConfig,
    agent_seeds: &[u64],
    conflict_base_tree: TreeId,
) -> Result<JoinSet<Result<AgentStats, SimError>>, SimError> {
    let land_gate = Arc::new(Semaphore::new(2));
    let mut join_set: JoinSet<Result<AgentStats, SimError>> = JoinSet::new();
    for (agent_idx, &agent_seed) in agent_seeds.iter().enumerate() {
        let actor = ActorId::parse(&format!("agent:sim-{agent_idx:03}"))?;
        let bearer = mint_agent_bearer(&harness.issuer, &harness.repo, &actor)?;
        let ctx = AgentContext {
            agent_idx,
            seed: agent_seed,
            rounds_per_agent: cfg.rounds_per_agent,
            conflict_probability: cfg.conflict_probability,
            sparse_checkouts: cfg.sparse_checkouts,
            base_url: harness.server.base_url(),
            ca_cert_path: harness.ca_cert_path.clone(),
            bearer,
            actor,
            repo: harness.repo.clone(),
            main_ref: harness.main_ref.clone(),
            ws_cache_dir: harness.ws_cache_dir.clone(),
            ws_root_dir: harness.ws_root_dir.clone(),
            shared_provider: Arc::clone(&harness.shared_provider),
            client_cas: Arc::clone(&harness.client_cas),
            land_gate: Arc::clone(&land_gate),
            genesis_cs: seeded.genesis_cs,
            conflict_base_cs: seeded.initial_cs,
            conflict_base_tree,
            initial_head_cs: seeded.main_head_cs,
            initial_root_tree: seeded.main_root_tree,
            num_modules: seeded.num_modules,
            sample_query_path: seeded.sample_query_path.clone(),
        };
        join_set.spawn(run_agent_task(ctx));
    }
    Ok(join_set)
}

async fn collect_agent_results(
    mut join_set: JoinSet<Result<AgentStats, SimError>>,
) -> Result<AgentStats, SimError> {
    let mut aggregate = AgentStats::default();
    while let Some(joined) = join_set.join_next().await {
        let stats = joined.map_err(|err| {
            SimError::InvariantViolation(format!("agent task panicked or cancelled: {err}"))
        })??;
        aggregate
            .workspace_setup_ms
            .extend(stats.workspace_setup_ms);
        aggregate.status_checks += stats.status_checks;
        aggregate.checkout_free_queries += stats.checkout_free_queries;
        aggregate.commits_attempted += stats.commits_attempted;
        aggregate.lands_succeeded += stats.lands_succeeded;
        aggregate.conflicts_expected_and_observed += stats.conflicts_expected_and_observed;
        aggregate.client_restarts += stats.client_restarts;
        aggregate.committed_entries.extend(stats.committed_entries);
    }
    Ok(aggregate)
}

async fn boot_sim_harness(cfg: &SimConfig) -> Result<SimHarness, SimError> {
    ensure_rustls_provider();
    let dir = tempfile::tempdir()?;
    let server_cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        dir.path().join("server-cas"),
    ))?);
    let client_cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        dir.path().join("client-cas"),
    ))?);
    let store = Arc::new(
        SqliteMetadataStore::open(
            SqliteStoreConfig::new(dir.path().join("meta.db"))
                .with_reader_pool_size(16)
                .with_busy_timeout_ms(10_000),
        )
        .await?,
    );

    let issuer = generate_keypair();
    let auth = Arc::new(AuthVerifier::new().with_issuer(issuer.public_key()));
    let state = ServerState::new(
        Arc::clone(&server_cas) as Arc<dyn CasStore>,
        Arc::clone(&store) as Arc<dyn MetadataStore>,
        auth,
    );

    let (tls_cfg, ca_cert_path) = if cfg.use_tls {
        let bundle = generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
        let ca_path = dir.path().join("ca.pem");
        fs::write(&ca_path, bundle.cert_pem.as_bytes())?;
        let tls = load_rustls_server_config(bundle.cert_pem.as_bytes(), bundle.key_pem.as_bytes())?;
        (Some(tls), Some(ca_path))
    } else {
        (None, None)
    };

    let server = ServerHandle::spawn_test_server(tls_cfg, state).await?;
    let ws_cache_dir = dir.path().join("ws-cache");
    let ws_root_dir = dir.path().join("workspaces");
    fs::create_dir_all(&ws_cache_dir)?;
    fs::create_dir_all(&ws_root_dir)?;
    let shared_provider = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        &ws_cache_dir,
        &ws_root_dir,
    )));

    Ok(SimHarness {
        _dir: dir,
        server_cas,
        client_cas,
        shared_provider,
        ws_cache_dir,
        ws_root_dir,
        ca_cert_path,
        issuer,
        repo: RepoId::parse("dvalin-sim")?,
        main_ref: RefName::parse("refs/heads/main")?,
        server,
        store,
    })
}

fn build_seed_file_specs(cfg: &SimConfig, num_modules: usize) -> Vec<(String, Vec<u8>)> {
    let mut file_specs: Vec<(String, Vec<u8>)> = Vec::with_capacity(cfg.repo_file_count.max(3));
    file_specs.push((
        "README.md".to_owned(),
        format!("# Dvalin Simulation Repository\nseed={}\n", cfg.seed).into_bytes(),
    ));
    file_specs.push((CONFLICT_PATH_STR.to_owned(), CONFLICT_GENESIS_BODY.to_vec()));
    let extra_files = cfg.repo_file_count.saturating_sub(2).max(1);
    for idx in 0..extra_files {
        let module_idx = idx % num_modules;
        let path = format!("modules/m{module_idx:02}/file_{idx:04}.txt");
        let body = format!(
            "module=m{module_idx:02}\nfile_index={idx:04}\nseed={}\n",
            cfg.seed
        );
        file_specs.push((path, body.into_bytes()));
    }
    file_specs
}

async fn seed_initial_repo(harness: &SimHarness, cfg: &SimConfig) -> Result<SeededRepo, SimError> {
    let num_modules = (cfg.repo_file_count / 10).clamp(4, 24);
    let file_specs = build_seed_file_specs(cfg, num_modules);
    let sample_query_path = CanonicalPath::parse("modules/m00/file_0000.txt")?;

    let genesis_refs: Vec<(&str, FileMode, &[u8])> = file_specs
        .iter()
        .map(|(p, b)| (p.as_str(), FileMode::Regular, b.as_slice()))
        .collect();
    let genesis_snap = build_and_persist_snapshot(&*harness.server_cas, &genesis_refs).await?;
    let mut genesis_deltas = Vec::with_capacity(file_specs.len());
    for (p, _) in &file_specs {
        genesis_deltas.push(PathDelta {
            path: CanonicalPath::parse(p)?,
            kind: DeltaKind::Added,
        });
    }

    let seed_actor = ActorId::parse("agent:seed")?;
    let genesis_resp = commit_changeset(
        &*harness.server_cas,
        &*harness.store,
        CommitRequest {
            repo: harness.repo.clone(),
            parents: Vec::new(),
            tree: genesis_snap.root,
            author: seed_actor.clone(),
            message: "seed genesis tree".to_owned(),
            deltas: genesis_deltas,
            update_ref: None,
            expected_ref_target: None,
        },
    )
    .await?;
    let genesis_cs = genesis_resp.changeset.id;

    let initial_cs = commit_single_file_update(
        harness,
        &file_specs,
        CONFLICT_PATH_STR,
        CONFLICT_BASE_BODY,
        vec![genesis_cs],
        &seed_actor,
        "seed base conflict slot",
        true,
        None,
    )
    .await?;

    let (main_head_cs, main_root_tree, active_conflict_body) = if cfg.conflict_probability > 0.0 {
        let winner_cs = commit_single_file_update(
            harness,
            &file_specs,
            CONFLICT_PATH_STR,
            CONFLICT_WINNER_BODY,
            vec![initial_cs.0],
            &seed_actor,
            "seed conflict winner on main",
            true,
            Some(initial_cs.0),
        )
        .await?;
        (winner_cs.0, winner_cs.1, CONFLICT_WINNER_BODY.to_vec())
    } else {
        (initial_cs.0, initial_cs.1, CONFLICT_BASE_BODY.to_vec())
    };

    let mut expected_baseline = BTreeMap::new();
    for (path_str, bytes) in file_specs {
        let path = CanonicalPath::parse(&path_str)?;
        let content = if path_str == CONFLICT_PATH_STR {
            active_conflict_body.clone()
        } else {
            bytes
        };
        let blob_id = BlobId::hash_bytes(&content);
        expected_baseline.insert(path, (blob_id, content));
    }

    Ok(SeededRepo {
        genesis_cs,
        initial_cs: initial_cs.0,
        main_head_cs,
        main_root_tree,
        num_modules,
        sample_query_path,
        expected_baseline,
    })
}

#[allow(clippy::too_many_arguments)]
async fn commit_single_file_update(
    harness: &SimHarness,
    base_specs: &[(String, Vec<u8>)],
    target_path: &str,
    new_bytes: &[u8],
    parents: Vec<ChangesetId>,
    author: &ActorId,
    message: &str,
    update_main: bool,
    expected_ref_target: Option<ChangesetId>,
) -> Result<(ChangesetId, TreeId), SimError> {
    let refs: Vec<(&str, FileMode, &[u8])> = base_specs
        .iter()
        .map(|(p, b)| {
            let bytes = if p == target_path {
                new_bytes
            } else {
                b.as_slice()
            };
            (p.as_str(), FileMode::Regular, bytes)
        })
        .collect();
    let snap = build_and_persist_snapshot(&*harness.server_cas, &refs).await?;
    let resp = commit_changeset(
        &*harness.server_cas,
        &*harness.store,
        CommitRequest {
            repo: harness.repo.clone(),
            parents,
            tree: snap.root,
            author: author.clone(),
            message: message.to_owned(),
            deltas: vec![PathDelta {
                path: CanonicalPath::parse(target_path)?,
                kind: DeltaKind::Modified,
            }],
            update_ref: update_main.then(|| harness.main_ref.clone()),
            expected_ref_target,
        },
    )
    .await?;
    Ok((resp.changeset.id, snap.root))
}

async fn warm_client_cas(harness: &SimHarness, seeded: &SeededRepo) -> Result<(), SimError> {
    let seed_actor = ActorId::parse("agent:warmup")?;
    let bearer = mint_agent_bearer(&harness.issuer, &harness.repo, &seed_actor)?;
    let client = build_http_client(
        &harness.server.base_url(),
        harness.ca_cert_path.as_deref(),
        &bearer,
    )?;

    sync_tree_from_server(
        &client,
        &harness.client_cas,
        &harness.repo,
        seeded.main_root_tree,
    )
    .await?;
    let initial_stored = harness
        .store
        .get_changeset(&harness.repo, &seeded.initial_cs)
        .await?
        .ok_or_else(|| SimError::InvariantViolation("missing initial_cs".to_owned()))?;
    sync_tree_from_server(
        &client,
        &harness.client_cas,
        &harness.repo,
        initial_stored.changeset.tree,
    )
    .await?;
    let _ = harness
        .shared_provider
        .projection_cache()
        .ensure_projected(&seeded.main_root_tree, &*harness.client_cas)
        .await?;
    Ok(())
}

fn mint_agent_bearer(
    issuer: &Ed25519Keypair,
    repo: &RepoId,
    subject: &ActorId,
) -> Result<String, SimError> {
    let subject_kp = generate_keypair();
    let now = current_epoch_ms();
    let token = mint_scoped_token(
        issuer,
        ActorId::parse("authority:sim")?,
        subject.clone(),
        subject_kp.public_key(),
        CapabilityScope::new(
            repo.clone(),
            Vec::new(),
            BTreeSet::from([Permission::Read, Permission::Write, Permission::Land]),
        ),
        now,
        now + 3_600_000,
    )?;
    Ok(encode_bearer_token(&token)?)
}

fn build_http_client(
    base_url: &str,
    ca_cert_path: Option<&Path>,
    bearer: &str,
) -> Result<DvalinClient, SimError> {
    let cfg = DvalinClientConfig::new(base_url)
        .with_token(Some(bearer.to_owned()))
        .with_ca_cert_path(ca_cert_path.map(Path::to_path_buf));
    Ok(DvalinClient::new(cfg)?)
}

async fn run_agent_task(ctx: AgentContext) -> Result<AgentStats, SimError> {
    let mut rng = ChaCha8Rng::seed_from_u64(ctx.seed);
    let mut stats = AgentStats::default();
    let mut client = build_http_client(&ctx.base_url, ctx.ca_cert_path.as_deref(), &ctx.bearer)?;
    let mut provider = Arc::clone(&ctx.shared_provider);

    let sparse_prefixes = if ctx.sparse_checkouts {
        vec![
            CanonicalPath::parse(&format!("modules/m{:02}", ctx.agent_idx % ctx.num_modules))?,
            CanonicalPath::parse("shared")?,
        ]
    } else {
        Vec::new()
    };

    let ws_id = WorkspaceId::parse(&format!("ws-agent-{:03}", ctx.agent_idx))?;
    let mut active_handle = materialize_timed_workspace(
        &provider,
        &ctx,
        &ws_id,
        ctx.initial_head_cs,
        ctx.initial_root_tree,
        &sparse_prefixes,
        &mut stats,
    )
    .await?;
    let mut current_base_cs = ctx.initial_head_cs;
    let mut current_base_tree = ctx.initial_root_tree;

    let should_restart_this_agent = ctx.agent_idx == 0 || rng.random_bool(0.20);
    let restart_round = if should_restart_this_agent {
        Some(rng.random_range(0..ctx.rounds_per_agent))
    } else {
        None
    };

    for round in 0..ctx.rounds_per_agent {
        let do_conflict = rng.random::<f64>() < ctx.conflict_probability;
        let do_restart = restart_round == Some(round);

        (current_base_cs, current_base_tree) = run_single_agent_round(
            &ctx,
            &mut rng,
            &mut client,
            &mut provider,
            &active_handle,
            current_base_cs,
            current_base_tree,
            round,
            do_conflict,
            do_restart,
            &mut stats,
        )
        .await?;

        if round + 1 < ctx.rounds_per_agent {
            provider.destroy(&ws_id).await?;
            active_handle = materialize_timed_workspace(
                &provider,
                &ctx,
                &ws_id,
                ctx.initial_head_cs,
                ctx.initial_root_tree,
                &sparse_prefixes,
                &mut stats,
            )
            .await?;
        }
    }

    provider.destroy(&ws_id).await?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
async fn run_single_agent_round(
    ctx: &AgentContext,
    rng: &mut ChaCha8Rng,
    client: &mut DvalinClient,
    provider: &mut Arc<LocalWorkspaceProvider>,
    active_handle: &WorkspaceHandle,
    current_base_cs: ChangesetId,
    current_base_tree: TreeId,
    round: usize,
    do_conflict: bool,
    do_restart: bool,
    stats: &mut AgentStats,
) -> Result<(ChangesetId, TreeId), SimError> {
    run_checkout_free_queries(client, ctx, current_base_cs, stats).await?;

    let rel_path_str = format!("modules/agent_{:03}/round_{round:02}.txt", ctx.agent_idx);
    let rel_path = CanonicalPath::parse(&rel_path_str)?;
    let nonce: u64 = rng.random();
    let file_bytes = format!(
        "agent={:03}\nround={round:02}\nnonce={nonce:016x}\n",
        ctx.agent_idx
    )
    .into_bytes();

    write_workspace_file(
        Path::new(&active_handle.root_path),
        &rel_path_str,
        &file_bytes,
    )?;

    if do_restart {
        *client = build_http_client(&ctx.base_url, ctx.ca_cert_path.as_deref(), &ctx.bearer)?;
        *provider = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
            &ctx.ws_cache_dir,
            &ctx.ws_root_dir,
        )));
        stats.client_restarts += 1;
    }

    let ws_status = provider.status(active_handle, &*ctx.client_cas).await?;
    stats.status_checks += 1;
    verify_dirty_contains(&ws_status.dirty, &rel_path)?;

    if do_restart {
        let _ = provider
            .projection_cache()
            .ensure_projected(&ctx.initial_root_tree, &*ctx.client_cas)
            .await?;
    }

    let (committed_cs_id, committed_tree) = commit_dirty_changes(
        client,
        &ctx.client_cas,
        &ctx.repo,
        &ctx.actor,
        current_base_cs,
        current_base_tree,
        &[(rel_path.clone(), file_bytes.clone(), DeltaKind::Added)],
        &format!("agent {:03} round {round}", ctx.agent_idx),
    )
    .await?;
    stats.commits_attempted += 1;

    let land_resp = {
        let _permit =
            ctx.land_gate.acquire().await.map_err(|err| {
                SimError::InvariantViolation(format!("land semaphore closed: {err}"))
            })?;
        land_with_retry(
            client,
            &LandRequest {
                repo: ctx.repo.clone(),
                changeset: committed_cs_id,
                target_ref: ctx.main_ref.clone(),
                author: ctx.actor.clone(),
                expected_head: None,
            },
            ctx.agent_idx,
        )
        .await?
    };

    match land_resp {
        LandResponse::Landed { .. } => {
            stats.lands_succeeded += 1;
            stats
                .committed_entries
                .push((rel_path, BlobId::hash_bytes(&file_bytes), file_bytes));
        }
        LandResponse::Conflicts { conflicts, .. } => {
            return Err(SimError::InvariantViolation(format!(
                "non-overlapping agent {:03} round {round} unexpectedly conflicted: {conflicts:?}",
                ctx.agent_idx
            )));
        }
    }

    if do_conflict {
        execute_forced_conflict_storm(client, ctx, round, stats).await?;
    }

    Ok((committed_cs_id, committed_tree))
}

async fn materialize_timed_workspace(
    provider: &LocalWorkspaceProvider,
    ctx: &AgentContext,
    ws_id: &WorkspaceId,
    changeset: ChangesetId,
    root_tree: TreeId,
    sparse_prefixes: &[CanonicalPath],
    stats: &mut AgentStats,
) -> Result<WorkspaceHandle, SimError> {
    let started = Instant::now();
    let handle = provider
        .materialize(
            MaterializeRequest {
                workspace_id: ws_id.clone(),
                repo: ctx.repo.clone(),
                owner: ctx.actor.clone(),
                changeset,
                root_tree,
                sparse_prefixes: sparse_prefixes.to_vec(),
                destination_hint: None,
            },
            &*ctx.client_cas,
        )
        .await?;
    stats
        .workspace_setup_ms
        .push(started.elapsed().as_secs_f64() * 1000.0);
    Ok(handle)
}

async fn run_checkout_free_queries(
    client: &DvalinClient,
    ctx: &AgentContext,
    target_cs: ChangesetId,
    stats: &mut AgentStats,
) -> Result<(), SimError> {
    let read_resp = client
        .read_file(&ReadFileRequest {
            repo: ctx.repo.clone(),
            changeset: target_cs,
            path: ctx.sample_query_path.clone(),
            offset: None,
            limit_bytes: None,
        })
        .await?;
    if read_resp.data.is_empty() {
        return Err(SimError::InvariantViolation(
            "checkout-free read_file returned empty sample payload".to_owned(),
        ));
    }

    let modules_dir = CanonicalPath::parse("modules")?;
    let tree_resp = client
        .list_tree(&ListTreeRequest {
            repo: ctx.repo.clone(),
            changeset: target_cs,
            directory: Some(modules_dir),
            recursive: false,
        })
        .await?;
    if tree_resp.entries.is_empty() {
        return Err(SimError::InvariantViolation(
            "checkout-free list_tree returned zero module entries".to_owned(),
        ));
    }

    let _diff = client
        .diff_changesets(&DiffChangesetsRequest {
            repo: ctx.repo.clone(),
            base: ctx.genesis_cs,
            target: target_cs,
            path_prefix: None,
        })
        .await?;

    let _affected = client
        .affected_paths(&AffectedPathsRequest {
            repo: ctx.repo.clone(),
            base: Some(ctx.genesis_cs),
            candidate: target_cs,
        })
        .await?;

    stats.checkout_free_queries += 4;
    Ok(())
}

async fn execute_forced_conflict_storm(
    client: &DvalinClient,
    ctx: &AgentContext,
    round: usize,
    stats: &mut AgentStats,
) -> Result<(), SimError> {
    let conflict_path = CanonicalPath::parse(CONFLICT_PATH_STR)?;
    let storm_bytes = format!(
        "line1\nconflict-slot=storm-agent-{:03}-round-{round:02}\nline3\n",
        ctx.agent_idx
    )
    .into_bytes();

    let (storm_cs_id, _) = commit_dirty_changes(
        client,
        &ctx.client_cas,
        &ctx.repo,
        &ctx.actor,
        ctx.conflict_base_cs,
        ctx.conflict_base_tree,
        &[(conflict_path.clone(), storm_bytes, DeltaKind::Modified)],
        &format!(
            "forced conflict storm agent {:03} round {round}",
            ctx.agent_idx
        ),
    )
    .await?;
    stats.commits_attempted += 1;

    let land_resp = {
        let _permit =
            ctx.land_gate.acquire().await.map_err(|err| {
                SimError::InvariantViolation(format!("land semaphore closed: {err}"))
            })?;
        land_with_retry(
            client,
            &LandRequest {
                repo: ctx.repo.clone(),
                changeset: storm_cs_id,
                target_ref: ctx.main_ref.clone(),
                author: ctx.actor.clone(),
                expected_head: None,
            },
            ctx.agent_idx,
        )
        .await?
    };

    match land_resp {
        LandResponse::Conflicts { conflicts, .. } => {
            let saw_expected = conflicts
                .iter()
                .any(|c| c.path == conflict_path && c.kind == PathConflictKind::TextContent);
            if !saw_expected {
                return Err(SimError::InvariantViolation(format!(
                    "expected TextContent conflict on `{CONFLICT_PATH_STR}`, got {conflicts:?}"
                )));
            }
            stats.conflicts_expected_and_observed += 1;
            Ok(())
        }
        LandResponse::Landed { head, .. } => Err(SimError::InvariantViolation(format!(
            "forced conflict storm by agent {:03} round {round} silently landed as {head}",
            ctx.agent_idx
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn commit_dirty_changes(
    client: &DvalinClient,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    actor: &ActorId,
    parent_cs: ChangesetId,
    parent_tree: TreeId,
    changes: &[(CanonicalPath, Vec<u8>, DeltaKind)],
    message: &str,
) -> Result<(ChangesetId, TreeId), SimError> {
    let mut leaves = load_tree_leaves_from_cas(cas, parent_tree).await?;
    let mut candidate_sizes: BTreeMap<ObjectId, u64> = BTreeMap::new();
    let mut deltas = Vec::with_capacity(changes.len());

    for (path, bytes, kind) in changes {
        let blob_id = cas.put_blob(bytes).await?;
        let size = u64::try_from(bytes.len())
            .map_err(|_| SimError::InvariantViolation("blob size overflow".to_owned()))?;
        candidate_sizes.insert(ObjectId::Blob(blob_id), size);
        leaves.insert(
            path.clone(),
            LeafEntry::new(
                path.clone(),
                FileMode::Regular,
                LeafKind::Blob { id: blob_id, size },
            )?,
        );
        deltas.push(PathDelta {
            path: path.clone(),
            kind: *kind,
        });
    }

    let snapshot = build_merkle_tree(leaves.into_values())?;
    let tree_obj_ids: Vec<ObjectId> = snapshot.trees.keys().copied().map(ObjectId::Tree).collect();
    let tree_present = cas.has_many(&tree_obj_ids).await?;
    for ((tree_id, tree), exists) in snapshot.trees.iter().zip(tree_present) {
        if !exists {
            let _ = cas.put_tree(tree).await?;
        }
        let raw_len = u64::try_from(tree.canonical_bytes()?.len())
            .map_err(|_| SimError::InvariantViolation("tree size overflow".to_owned()))?;
        candidate_sizes.insert(ObjectId::Tree(*tree_id), raw_len);
    }

    upload_missing_raw_objects(client, cas, repo, &candidate_sizes).await?;

    let resp = client
        .commit(&CommitRequest {
            repo: repo.clone(),
            parents: vec![parent_cs],
            tree: snapshot.root,
            author: actor.clone(),
            message: message.to_owned(),
            deltas,
            update_ref: None,
            expected_ref_target: None,
        })
        .await?;

    Ok((resp.changeset.id, snapshot.root))
}

async fn land_with_retry(
    client: &DvalinClient,
    req: &LandRequest,
    agent_idx: usize,
) -> Result<LandResponse, SimError> {
    for attempt in 0..MAX_CLIENT_LAND_RETRIES {
        match client.land(req).await {
            Ok(resp) => return Ok(resp),
            Err(dvalin_cli::CliError::Api { error, .. })
                if error.code == ApiErrorCode::Conflict
                    && error.retryable
                    && attempt + 1 < MAX_CLIENT_LAND_RETRIES =>
            {
                let backoff_ms =
                    u64::try_from(((attempt % 6) + 1) * 2 + (agent_idx % 5)).unwrap_or(5);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
            Err(err) => return Err(SimError::Client(err)),
        }
    }
    Err(SimError::InvariantViolation(format!(
        "agent {agent_idx:03} exceeded {MAX_CLIENT_LAND_RETRIES} client land retries"
    )))
}

async fn sync_tree_from_server(
    client: &DvalinClient,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    root_tree: TreeId,
) -> Result<(), SimError> {
    let mut visited = BTreeSet::new();
    let mut frontier = vec![root_tree];
    let mut blobs = BTreeSet::new();

    while !frontier.is_empty() {
        let obj_ids: Vec<ObjectId> = frontier.iter().copied().map(ObjectId::Tree).collect();
        fetch_missing_objects(client, cas, repo, &obj_ids).await?;

        let mut next = Vec::new();
        for tree_id in frontier {
            if !visited.insert(tree_id) {
                continue;
            }
            let tree = cas.get_tree(&tree_id).await?;
            for entry in tree.entries() {
                match entry.kind {
                    EntryKind::Tree { id } => {
                        if !visited.contains(&id) {
                            next.push(id);
                        }
                    }
                    EntryKind::Blob { id, .. } | EntryKind::Symlink { target: id } => {
                        blobs.insert(ObjectId::Blob(id));
                    }
                }
            }
        }
        frontier = next;
    }

    let blob_ids: Vec<ObjectId> = blobs.into_iter().collect();
    for chunk in blob_ids.chunks(CAS_SYNC_BATCH_SIZE) {
        fetch_missing_objects(client, cas, repo, chunk).await?;
    }
    Ok(())
}

async fn fetch_missing_objects(
    client: &DvalinClient,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    candidates: &[ObjectId],
) -> Result<(), SimError> {
    if candidates.is_empty() {
        return Ok(());
    }
    let flags = cas.has_many(candidates).await?;
    let missing_local: Vec<ObjectId> = candidates
        .iter()
        .zip(flags)
        .filter_map(|(&id, present)| (!present).then_some(id))
        .collect();
    if missing_local.is_empty() {
        return Ok(());
    }

    for chunk in missing_local.chunks(CAS_SYNC_BATCH_SIZE) {
        let frames = client
            .get_batch(&GetBatchRequest {
                repo: repo.clone(),
                ids: chunk.to_vec(),
                preferred_encoding: ObjectEncoding::Raw,
            })
            .await?;
        let _ = decode_frames_into_cas(&frames, chunk, cas).await?;
    }
    Ok(())
}

async fn upload_missing_raw_objects(
    client: &DvalinClient,
    cas: &LocalNvmeCas,
    repo: &RepoId,
    candidate_sizes: &BTreeMap<ObjectId, u64>,
) -> Result<(), SimError> {
    if candidate_sizes.is_empty() {
        return Ok(());
    }
    let all_ids: Vec<ObjectId> = candidate_sizes.keys().copied().collect();
    let mut to_upload = Vec::new();
    for chunk in all_ids.chunks(CAS_SYNC_BATCH_SIZE) {
        let resp = client
            .has_many(&HasManyRequest {
                repo: repo.clone(),
                ids: chunk.to_vec(),
            })
            .await?;
        to_upload.extend(resp.missing);
    }

    for chunk in to_upload.chunks(CAS_SYNC_BATCH_SIZE) {
        let frames =
            encode_objects_as_frames(cas, chunk, candidate_sizes, ObjectEncoding::Raw).await?;
        let _ = client.put_batch(&frames).await?;
    }
    Ok(())
}

async fn load_tree_leaves_from_cas(
    cas: &LocalNvmeCas,
    root_tree: TreeId,
) -> Result<BTreeMap<CanonicalPath, LeafEntry>, SimError> {
    let mut leaves = BTreeMap::new();
    let mut stack = vec![(root_tree, None::<CanonicalPath>)];
    while let Some((tree_id, prefix)) = stack.pop() {
        let tree = cas.get_tree(&tree_id).await?;
        for entry in tree.entries() {
            let child_path = match &prefix {
                None => CanonicalPath::parse(&entry.name)?,
                Some(parent) => parent.join_segment(&entry.name)?,
            };
            match entry.kind {
                EntryKind::Tree { id } => stack.push((id, Some(child_path))),
                EntryKind::Blob { id, size } => {
                    leaves.insert(
                        child_path.clone(),
                        LeafEntry::new(child_path, entry.mode, LeafKind::Blob { id, size })?,
                    );
                }
                EntryKind::Symlink { target } => {
                    leaves.insert(
                        child_path.clone(),
                        LeafEntry::new(
                            child_path,
                            FileMode::Symlink,
                            LeafKind::Symlink { target },
                        )?,
                    );
                }
            }
        }
    }
    Ok(leaves)
}

fn write_workspace_file(ws_root: &Path, rel_path: &str, bytes: &[u8]) -> Result<(), SimError> {
    let abs = ws_root.join(rel_path);
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(abs, bytes)?;
    Ok(())
}

fn verify_dirty_contains(
    dirty: &[dvalin_core::DirtyEntry],
    expected_path: &CanonicalPath,
) -> Result<(), SimError> {
    let found = dirty
        .iter()
        .any(|entry| &entry.path == expected_path && entry.kind == DirtyEntryKind::Added);
    if !found {
        return Err(SimError::InvariantViolation(format!(
            "workspace status missed newly written `{expected_path}` (dirty={dirty:?})"
        )));
    }
    Ok(())
}

async fn verify_final_main_state(
    harness: &SimHarness,
    expected_baseline: &BTreeMap<CanonicalPath, (BlobId, Vec<u8>)>,
    committed_entries: &[(CanonicalPath, BlobId, Vec<u8>)],
) -> Result<(bool, u64), SimError> {
    let refs = harness.store.list_refs(&harness.repo).await?;
    let main_rec = refs
        .into_iter()
        .find(|r| r.name == harness.main_ref)
        .ok_or_else(|| SimError::InvariantViolation("missing final refs/heads/main".to_owned()))?;
    let final_cs = harness
        .store
        .get_changeset(&harness.repo, &main_rec.target)
        .await?
        .ok_or_else(|| {
            SimError::InvariantViolation(format!(
                "final main changeset {} missing from store",
                main_rec.target
            ))
        })?;

    let (merkle_verified, final_leaves) =
        verify_merkle_tree_dag(&*harness.server_cas, final_cs.changeset.tree).await?;

    let mut lost_commits = 0_u64;
    for (path, expected_blob, expected_bytes) in expected_baseline
        .iter()
        .map(|(p, (id, b))| (p, id, b))
        .chain(committed_entries.iter().map(|(p, id, b)| (p, id, b)))
    {
        match final_leaves.get(path) {
            Some(LeafEntry {
                kind: LeafKind::Blob { id, size },
                ..
            }) if id == expected_blob
                && *size == u64::try_from(expected_bytes.len()).unwrap_or(u64::MAX) =>
            {
                let stored = harness.server_cas.get_blob(id).await?;
                if &stored != expected_bytes {
                    lost_commits = lost_commits.saturating_add(1);
                }
            }
            _ => {
                lost_commits = lost_commits.saturating_add(1);
            }
        }
    }

    Ok((merkle_verified, lost_commits))
}

async fn verify_merkle_tree_dag(
    cas: &dyn CasStore,
    root_tree: TreeId,
) -> Result<(bool, BTreeMap<CanonicalPath, LeafEntry>), SimError> {
    enum WalkStep {
        Enter {
            id: TreeId,
            prefix: Option<CanonicalPath>,
        },
        Exit {
            id: TreeId,
        },
    }

    let mut verified_trees: BTreeMap<TreeId, Tree> = BTreeMap::new();
    let mut verified_blobs: HashSet<BlobId> = HashSet::new();
    let mut active: BTreeSet<TreeId> = BTreeSet::new();
    let mut leaves: BTreeMap<CanonicalPath, LeafEntry> = BTreeMap::new();

    let mut stack = vec![WalkStep::Enter {
        id: root_tree,
        prefix: None,
    }];

    while let Some(step) = stack.pop() {
        match step {
            WalkStep::Exit { id } => {
                active.remove(&id);
            }
            WalkStep::Enter { id, prefix } => {
                if !active.insert(id) {
                    return Ok((false, leaves));
                }
                let tree = if let Some(cached) = verified_trees.get(&id) {
                    cached.clone()
                } else {
                    let fetched = cas.get_tree(&id).await?;
                    if fetched.compute_id()? != id {
                        return Ok((false, leaves));
                    }
                    verified_trees.insert(id, fetched.clone());
                    fetched
                };

                stack.push(WalkStep::Exit { id });

                let mut child_dirs = Vec::new();
                for entry in tree.entries() {
                    let child_path = match &prefix {
                        None => CanonicalPath::parse(&entry.name)?,
                        Some(parent) => parent.join_segment(&entry.name)?,
                    };
                    match entry.kind {
                        EntryKind::Tree { id: child_id } => {
                            if entry.mode != FileMode::Directory {
                                return Ok((false, leaves));
                            }
                            child_dirs.push(WalkStep::Enter {
                                id: child_id,
                                prefix: Some(child_path),
                            });
                        }
                        EntryKind::Blob { id: blob_id, size } => {
                            if !verified_blobs.contains(&blob_id) {
                                let bytes = cas.get_blob(&blob_id).await?;
                                if BlobId::hash_bytes(&bytes) != blob_id
                                    || u64::try_from(bytes.len()).ok() != Some(size)
                                {
                                    return Ok((false, leaves));
                                }
                                verified_blobs.insert(blob_id);
                            }
                            leaves.insert(
                                child_path.clone(),
                                LeafEntry::new(
                                    child_path,
                                    entry.mode,
                                    LeafKind::Blob { id: blob_id, size },
                                )?,
                            );
                        }
                        EntryKind::Symlink { target } => {
                            if !verified_blobs.contains(&target) {
                                let bytes = cas.get_blob(&target).await?;
                                if BlobId::hash_bytes(&bytes) != target {
                                    return Ok((false, leaves));
                                }
                                verified_blobs.insert(target);
                            }
                            leaves.insert(
                                child_path.clone(),
                                LeafEntry::new(
                                    child_path,
                                    FileMode::Symlink,
                                    LeafKind::Symlink { target },
                                )?,
                            );
                        }
                    }
                }
                for child in child_dirs.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
    }

    Ok((true, leaves))
}

struct AggregatedCasStats {
    ram_hits: u64,
    disk_hits: u64,
    total_hits: u64,
    misses: u64,
    ram_hit_rate: f64,
}

fn aggregate_cas_stats(
    server_stats: dvalin_cas::CasCacheStats,
    client_stats: dvalin_cas::CasCacheStats,
) -> AggregatedCasStats {
    let ram_hits = server_stats.hits.saturating_add(client_stats.hits);
    let disk_hits = server_stats
        .disk_hits
        .saturating_add(client_stats.disk_hits);
    let total_hits = ram_hits.saturating_add(disk_hits);
    let misses = server_stats.misses.saturating_add(client_stats.misses);
    let ram_hit_rate = compute_hit_rate(ram_hits, misses);
    AggregatedCasStats {
        ram_hits,
        disk_hits,
        total_hits,
        misses,
        ram_hit_rate,
    }
}

fn compute_hit_rate(hits: u64, misses: u64) -> f64 {
    let total = hits.saturating_add(misses);
    if total == 0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    {
        (hits as f64) / (total as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn aggregate_cas_stats_separates_ram_lru_and_nvme_disk_hits() -> TestResult {
        let dir = tempfile::tempdir()?;
        let server_cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path().join("server-cas")))?;
        let client_cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path().join("client-cas")))?;

        let s_blob = server_cas.put_blob(b"server payload").await?;
        let c_blob = client_cas.put_blob(b"client payload").await?;

        // Warm RAM-LRU hits
        assert_eq!(server_cas.get_blob(&s_blob).await?, b"server payload");
        assert_eq!(client_cas.get_blob(&c_blob).await?, b"client payload");

        // Evict RAM cache on client_cas to force a RAM miss + NVMe disk hit
        client_cas.clear_cache();
        assert_eq!(client_cas.get_blob(&c_blob).await?, b"client payload");

        // Compressed read on server_cas hits NVMe disk directly
        let compressed = server_cas
            .get_compressed_object(&ObjectId::Blob(s_blob))
            .await?;
        assert_ne!(compressed.len(), 0);

        let summary = aggregate_cas_stats(server_cas.stats(), client_cas.stats());
        assert_eq!(summary.ram_hits, 2);
        assert_eq!(summary.disk_hits, 2);
        assert_eq!(summary.total_hits, 4);
        assert_eq!(summary.misses, 1);
        assert!((summary.ram_hit_rate - (2.0 / 3.0)).abs() < 1e-12);
        Ok(())
    }
}
