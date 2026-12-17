//! Forge warm worker daemon (`dvalin-worker`) entrypoint.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{CasStore, WorkspaceProvider};
use dvalin_forge::env_layer::{DEFAULT_MAX_ENV_LAYER_BYTES, EnvLayerCache, EnvLayerCacheConfig};
use dvalin_forge::{
    ActionCache, CoordinatorClient, CoordinatorClientConfig, DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_JOB_LEASE_SECS, DEFAULT_OPERATOR_ENV_CEILING, DEFAULT_WORKER_POLL_INTERVAL,
    DispatchSource, DispatcherError, ForgeError, JobDispatchReport, LocalFileQueue, Result,
    SandboxConfig, SandboxIsolation, TargetGraph, WarmWorkerPool, WorkerDispatcher,
    WorkerDispatcherConfig, WorkerPoolConfig, filter_safe_host_env, is_dangerous_env_key,
    load_token_from_file, parse_token_material, sanitize_env_ceiling,
};
use dvalin_workspace::{LocalWorkspaceConfig, LocalWorkspaceProvider};
use serde::Serialize;
use tokio::sync::watch;

const DEFAULT_FALLBACK_TIMEOUT_SECS: u64 = 300;
const TOKEN_ENV_VAR: &str = "DVALIN_TOKEN";

#[derive(Debug, Parser)]
#[allow(clippy::struct_excessive_bools)]
#[command(
    name = "dvalin-worker",
    version,
    about = "Warm Copy-on-Write worker daemon for Dvalin Forge"
)]
struct WorkerArgs {
    /// Directory storing sharded local `NVMe` CAS blobs and trees.
    #[arg(long)]
    cas_dir: Option<PathBuf>,

    /// Directory storing deterministic action cache index entries.
    #[arg(long)]
    cache_dir: Option<PathBuf>,

    /// Directory where ephemeral Copy-on-Write build workspaces are materialized.
    #[arg(long)]
    workspaces_dir: Option<PathBuf>,

    /// Maximum number of concurrent sandboxed build/test targets.
    #[arg(long)]
    concurrency: Option<usize>,

    /// Optional path to a fallback `dvalin.toml` manifest used when absent from `head_tree`.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Coordinator `dvalind` base URL (`https://...` or loopback `http://...`).
    #[arg(long)]
    server: Option<String>,

    /// Unique worker identifier presented to `dvalind` in claim/heartbeat/complete RPCs.
    #[arg(long)]
    worker_id: Option<String>,

    /// Raw capability bearer token (or JSON from `dvalind mint-token`).
    #[arg(long)]
    token: Option<String>,

    /// Path to a capability bearer token file (`0600`, raw hex or JSON from `dvalind mint-token`).
    #[arg(long)]
    token_file: Option<PathBuf>,

    /// Custom PEM root CA certificate validating the coordinator's `rustls` TLS endpoint.
    #[arg(long)]
    ca_cert: Option<PathBuf>,

    /// Local directory-backed file queue (`pending/`, `in-progress/`, `completed/`).
    #[arg(long)]
    queue_dir: Option<PathBuf>,

    /// Strict operator ceiling allowlist of host env variable names passed to jobs.
    #[arg(long, value_delimiter = ',')]
    env_ceiling: Option<Vec<String>>,

    /// Fail closed if Linux user/net/mount namespace + cgroups v2 isolation cannot be enabled.
    #[arg(long)]
    require_isolation: bool,

    /// Per-job memory limit enforced via cgroups v2 (`memory.max`) in bytes.
    #[arg(long)]
    max_memory_bytes: Option<u64>,

    /// Per-job CPU quota percentage (`1..=10000`) enforced via cgroups v2 (`cpu.max`).
    #[arg(long)]
    cpu_quota_percent: Option<u32>,

    /// Coordinator/queue idle poll interval in milliseconds.
    #[arg(long)]
    poll_interval_ms: Option<u64>,

    /// Requested coordinator job lease duration in seconds.
    #[arg(long)]
    lease_secs: Option<u64>,

    /// Fallback per-target execution timeout in seconds when omitted from `dvalin.toml`.
    #[arg(long)]
    default_timeout_secs: Option<u64>,

    /// Maximum combined disk budget in bytes for shared host environment layers.
    #[arg(long)]
    max_env_layer_bytes: Option<u64>,

    /// Emit machine-readable JSON startup/dispatch summary.
    #[arg(long)]
    json: bool,

    /// Validate readiness (or execute one claim/dispatch cycle if `--server`/`--queue-dir` set) and exit.
    #[arg(long)]
    once: bool,

    /// Internal flag used across stripped `exec()` when bearer token originated from `DVALIN_TOKEN`.
    #[arg(long, hide = true)]
    internal_token_stdin: bool,
}

#[derive(Debug, Serialize)]
struct WorkerStartupReport {
    version: &'static str,
    cas_dir: PathBuf,
    cache_dir: PathBuf,
    workspaces_dir: PathBuf,
    concurrency: usize,
    max_env_layer_bytes: u64,
    isolation: SandboxIsolation,
    require_isolation: bool,
    env_ceiling: Vec<String>,
    targets_loaded: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    reports: Option<Vec<JobDispatchReport>>,
}

fn main() -> ExitCode {
    let args = WorkerArgs::parse();

    let token = match resolve_initial_token(&args) {
        Ok(tok) => tok,
        Err(err) => {
            eprintln!("dvalin-worker error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = strip_dangerous_host_env(&args, token.as_deref()) {
        eprintln!("dvalin-worker env sanitization error: {err}");
        return ExitCode::FAILURE;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("dvalin-worker failed to start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(run_worker(args, token)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dvalin-worker error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_opt_string(arg: Option<&str>, env_key: &str) -> Option<String> {
    arg.map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env::var(env_key)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
}

fn resolve_opt_path(arg: Option<&PathBuf>, env_key: &str) -> Option<PathBuf> {
    arg.cloned().or_else(|| {
        env::var_os(env_key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
}

fn resolve_initial_token(args: &WorkerArgs) -> Result<Option<String>> {
    if args.internal_token_stdin {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        return Ok(Some(parse_token_material(trimmed)?));
    }
    if let Some(raw) = &args.token {
        return Ok(Some(parse_token_material(raw)?));
    }
    if let Some(path) = resolve_opt_path(args.token_file.as_ref(), "DVALIN_WORKER_TOKEN_FILE") {
        return Ok(Some(load_token_from_file(&path)?));
    }
    if let Ok(raw) = env::var(TOKEN_ENV_VAR)
        && !raw.trim().is_empty()
    {
        return Ok(Some(parse_token_material(&raw)?));
    }
    Ok(None)
}

/// Strips dangerous ambient secret/credential variables from the daemon process environment via
/// safe Unix `exec()`, preserving PID and passing any env-originated coordinator bearer token
/// privately over an anonymous pipe (never via `environ` or `argv`).
#[cfg(unix)]
fn strip_dangerous_host_env(args: &WorkerArgs, resolved_token: Option<&str>) -> Result<()> {
    use std::os::unix::process::CommandExt;

    let has_dangerous = env::vars_os().any(|(k, _)| is_dangerous_env_key(&k.to_string_lossy()));
    if !has_dangerous {
        return Ok(());
    }

    let safe_env = filter_safe_host_env(env::vars_os());
    let exe = env::current_exe()?;
    let mut forwarded_args: Vec<OsString> = env::args_os().skip(1).collect();

    let needs_stdin_token = args.token.is_none()
        && args.token_file.is_none()
        && !args.internal_token_stdin
        && resolved_token.is_some();

    let mut cmd = Command::new(exe);
    if needs_stdin_token && let Some(token) = resolved_token {
        let (rx, mut tx) = std::io::pipe()?;
        tx.write_all(token.as_bytes())?;
        tx.write_all(b"\n")?;
        drop(tx);
        forwarded_args.push(OsString::from("--internal-token-stdin"));
        cmd.stdin(rx);
    }

    cmd.args(forwarded_args).env_clear().envs(safe_env);
    let err = cmd.exec();
    Err(ForgeError::Io(err))
}

#[cfg(not(unix))]
fn strip_dangerous_host_env(_args: &WorkerArgs, _resolved_token: Option<&str>) -> Result<()> {
    Ok(())
}

fn resolve_path(arg: Option<PathBuf>, env_key: &str, default: &str) -> PathBuf {
    arg.or_else(|| {
        env::var_os(env_key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
    .unwrap_or_else(|| PathBuf::from(default))
}

fn resolve_concurrency(arg: Option<usize>) -> Result<usize> {
    match arg {
        Some(value) => Ok(value),
        None => match env::var("DVALIN_WORKER_CONCURRENCY") {
            Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<usize>().map_err(|err| {
                ForgeError::InvalidGraph(format!(
                    "invalid DVALIN_WORKER_CONCURRENCY `{raw}`: {err}"
                ))
            }),
            _ => Ok(4),
        },
    }
}

fn resolve_env_ceiling(arg: Option<Vec<String>>) -> Vec<String> {
    let raw = arg.unwrap_or_else(|| match env::var("DVALIN_WORKER_ENV_CEILING") {
        Ok(val) if !val.trim().is_empty() => {
            val.split(',').map(|item| item.trim().to_owned()).collect()
        }
        _ => DEFAULT_OPERATOR_ENV_CEILING
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    });
    sanitize_env_ceiling(&raw)
}

fn resolve_max_env_layer_bytes(arg: Option<u64>) -> Result<u64> {
    match arg {
        Some(value) => Ok(value),
        None => match env::var("DVALIN_MAX_ENV_LAYER_BYTES") {
            Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<u64>().map_err(|err| {
                ForgeError::InvalidGraph(format!(
                    "invalid DVALIN_MAX_ENV_LAYER_BYTES `{raw}`: {err}"
                ))
            }),
            _ => Ok(DEFAULT_MAX_ENV_LAYER_BYTES),
        },
    }
}

fn resolve_worker_id(arg: Option<&str>) -> String {
    if let Some(id) = resolve_opt_string(arg, "DVALIN_WORKER_ID") {
        return id;
    }
    let host = env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| "local".to_owned());
    format!("dvalin-worker-{host}-{}", std::process::id())
}

async fn wait_for_shutdown_signal(shutdown_tx: watch::Sender<bool>) -> Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res?;
            }
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
    }
    let _ = shutdown_tx.send(true);
    Ok(())
}

async fn run_worker(args: WorkerArgs, token: Option<String>) -> Result<()> {
    let server_url = resolve_opt_string(args.server.as_deref(), "DVALIN_SERVER_URL");
    let queue_dir = resolve_opt_path(args.queue_dir.as_ref(), "DVALIN_WORKER_QUEUE_DIR");
    let ca_cert = resolve_opt_path(args.ca_cert.as_ref(), "DVALIN_CA_CERT");

    if server_url.is_some() && queue_dir.is_some() {
        return Err(DispatcherError::InvalidConfig(
            "--server and --queue-dir are mutually exclusive".to_owned(),
        )
        .into());
    }

    let cas_dir = resolve_path(args.cas_dir, "DVALIN_CAS_DIR", ".dvalin/cas");
    let cache_dir = resolve_path(args.cache_dir, "DVALIN_CACHE_DIR", ".dvalin/cache");
    let workspaces_dir = resolve_path(
        args.workspaces_dir,
        "DVALIN_WORKSPACES_DIR",
        ".dvalin/workspaces",
    );
    let concurrency = resolve_concurrency(args.concurrency)?;
    let config_path = args.config.or_else(|| {
        env::var_os("DVALIN_FORGE_CONFIG")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    if concurrency == 0 {
        return Err(ForgeError::InvalidGraph(
            "worker concurrency must be at least 1".to_owned(),
        ));
    }

    fs::create_dir_all(&workspaces_dir)?;

    let cas: Arc<dyn CasStore> = Arc::new(
        LocalNvmeCas::new(LocalCasConfig::new(&cas_dir))
            .map_err(|err| ForgeError::InvalidGraph(format!("CAS init failed: {err}")))?,
    );
    let action_cache = ActionCache::new(&cache_dir, Arc::clone(&cas))?;

    let max_env_layer_bytes = resolve_max_env_layer_bytes(args.max_env_layer_bytes)?;
    let default_timeout = Duration::from_secs(
        args.default_timeout_secs
            .unwrap_or(DEFAULT_FALLBACK_TIMEOUT_SECS)
            .max(1),
    );
    let env_ceiling = resolve_env_ceiling(args.env_ceiling);
    let pool = build_worker_pool(
        &cache_dir,
        &workspaces_dir,
        concurrency,
        max_env_layer_bytes,
        default_timeout,
        &env_ceiling,
        args.require_isolation,
        args.max_memory_bytes,
        args.cpu_quota_percent,
        &cas,
    )?;

    let fallback_graph = config_path
        .as_deref()
        .map(TargetGraph::from_toml_file)
        .transpose()?
        .map(Arc::new);
    let targets_loaded = fallback_graph.as_ref().map_or(0, |g| g.targets().len());

    let dispatcher = build_dispatcher(
        server_url.as_deref(),
        queue_dir.as_deref(),
        ca_cert,
        token,
        &resolve_worker_id(args.worker_id.as_deref()),
        args.poll_interval_ms
            .map_or(DEFAULT_WORKER_POLL_INTERVAL, Duration::from_millis),
        args.lease_secs.unwrap_or(DEFAULT_JOB_LEASE_SECS).max(1),
        fallback_graph,
        default_timeout,
        &cas,
        action_cache,
        &pool,
    )?;

    let mut report = WorkerStartupReport {
        version: env!("CARGO_PKG_VERSION"),
        cas_dir,
        cache_dir,
        workspaces_dir,
        concurrency: pool.config().concurrency,
        max_env_layer_bytes,
        isolation: pool.config().default_sandbox.isolation,
        require_isolation: pool.config().default_sandbox.require_isolation,
        env_ceiling,
        targets_loaded,
        reports: None,
    };

    drive_worker_mode(
        dispatcher.as_ref(),
        &pool,
        &mut report,
        args.once,
        args.json,
    )
    .await?;
    pool.shutdown().await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_worker_pool(
    cache_dir: &std::path::Path,
    workspaces_dir: &std::path::Path,
    concurrency: usize,
    max_env_layer_bytes: u64,
    default_timeout: Duration,
    env_ceiling: &[String],
    require_isolation: bool,
    max_memory_bytes: Option<u64>,
    cpu_quota_percent: Option<u32>,
    cas: &Arc<dyn CasStore>,
) -> Result<WarmWorkerPool> {
    let ws_config = LocalWorkspaceConfig::new(cache_dir, workspaces_dir);
    let workspace_provider: Arc<dyn WorkspaceProvider> =
        Arc::new(LocalWorkspaceProvider::new(ws_config));
    let env_layer_cache = EnvLayerCache::new(
        EnvLayerCacheConfig::new(cache_dir).with_max_env_layer_bytes(max_env_layer_bytes),
        Arc::clone(cas),
        Arc::clone(&workspace_provider),
    )?;
    let sandbox_cfg = SandboxConfig::new(default_timeout)
        .with_require_isolation(require_isolation)
        .with_env_ceiling_allowlist(Some(env_ceiling.to_vec()))
        .with_max_memory_bytes(max_memory_bytes)
        .with_cpu_quota_percent(cpu_quota_percent);
    let pool_cfg = WorkerPoolConfig::new(concurrency).with_default_sandbox(sandbox_cfg);
    Ok(
        WarmWorkerPool::new(pool_cfg, Arc::clone(cas), workspace_provider)?
            .with_env_layer_cache(env_layer_cache),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_dispatcher(
    server_url: Option<&str>,
    queue_dir: Option<&std::path::Path>,
    ca_cert: Option<PathBuf>,
    token: Option<String>,
    worker_id: &str,
    poll_interval: Duration,
    lease_secs: u64,
    fallback_graph: Option<Arc<TargetGraph>>,
    default_timeout: Duration,
    cas: &Arc<dyn CasStore>,
    action_cache: ActionCache,
    pool: &WarmWorkerPool,
) -> Result<Option<WorkerDispatcher>> {
    let source = if let Some(url) = server_url {
        let client_cfg = CoordinatorClientConfig::new(url)
            .with_token(token)
            .with_ca_cert_path(ca_cert);
        DispatchSource::Coordinator(CoordinatorClient::new(client_cfg)?)
    } else if let Some(dir) = queue_dir {
        DispatchSource::FileQueue(LocalFileQueue::open(dir)?)
    } else {
        return Ok(None);
    };

    let disp_cfg = WorkerDispatcherConfig::new(worker_id)
        .with_poll_interval(poll_interval)
        .with_lease_secs(lease_secs)
        .with_heartbeat_interval(
            DEFAULT_HEARTBEAT_INTERVAL.min(Duration::from_secs((lease_secs / 2).max(1))),
        )
        .with_fallback_graph(fallback_graph)
        .with_default_timeout(default_timeout);
    Ok(Some(WorkerDispatcher::new(
        disp_cfg,
        source,
        Arc::clone(cas),
        action_cache,
        pool.clone(),
    )?))
}

async fn drive_worker_mode(
    dispatcher: Option<&WorkerDispatcher>,
    pool: &WarmWorkerPool,
    report: &mut WorkerStartupReport,
    once: bool,
    json: bool,
) -> Result<()> {
    if let Some(dispatcher) = dispatcher {
        if once {
            let reports = dispatcher.run_once(pool.config().concurrency).await?;
            report.reports = Some(reports);
            emit_report(report, json)?;
        } else {
            emit_report(report, json)?;
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let sig_task = tokio::spawn(async move {
                let _ = wait_for_shutdown_signal(shutdown_tx).await;
            });
            dispatcher
                .run_loop(pool.config().concurrency, shutdown_rx)
                .await?;
            sig_task.abort();
        }
    } else {
        emit_report(report, json)?;
        if !once {
            let (shutdown_tx, _shutdown_rx) = watch::channel(false);
            wait_for_shutdown_signal(shutdown_tx).await?;
        }
    }
    Ok(())
}

fn emit_report(report: &WorkerStartupReport, json: bool) -> Result<()> {
    if json {
        let rendered = serde_json::to_string(report)
            .map_err(|err| ForgeError::InvalidGraph(format!("JSON encode failed: {err}")))?;
        println!("{rendered}");
    } else {
        let job_count = report.reports.as_ref().map_or(0, Vec::len);
        println!(
            "dvalin-worker {} ready (concurrency={}, max_env_layer_bytes={}, isolation={:?}, require_isolation={}, targets_loaded={}, jobs_processed={})",
            report.version,
            report.concurrency,
            report.max_env_layer_bytes,
            report.isolation,
            report.require_isolation,
            report.targets_loaded,
            job_count
        );
    }
    Ok(())
}
