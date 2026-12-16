//! Forge warm worker daemon (`dvalin-worker`) entrypoint.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{CasStore, WorkspaceProvider};
use dvalin_forge::{
    ActionCache, ForgeError, Result, SandboxIsolation, TargetGraph, WarmWorkerPool,
    WorkerPoolConfig,
};
use dvalin_workspace::{LocalWorkspaceConfig, LocalWorkspaceProvider};
use serde::Serialize;

#[derive(Debug, Parser)]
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

    /// Optional path to a `dvalin.toml` manifest to preload and validate at startup.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Emit machine-readable JSON startup summary.
    #[arg(long)]
    json: bool,

    /// Validate storage/configuration, initialize the pool, and exit without blocking.
    #[arg(long)]
    once: bool,
}

#[derive(Debug, Serialize)]
struct WorkerStartupReport {
    version: &'static str,
    cas_dir: PathBuf,
    cache_dir: PathBuf,
    workspaces_dir: PathBuf,
    concurrency: usize,
    isolation: SandboxIsolation,
    targets_loaded: usize,
}

fn main() -> ExitCode {
    let args = WorkerArgs::parse();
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

    match runtime.block_on(run_worker(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dvalin-worker error: {err}");
            ExitCode::FAILURE
        }
    }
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

async fn run_worker(args: WorkerArgs) -> Result<()> {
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
    let _action_cache = ActionCache::new(&cache_dir, Arc::clone(&cas))?;

    let ws_config = LocalWorkspaceConfig::new(&cache_dir, &workspaces_dir);
    let workspace_provider: Arc<dyn WorkspaceProvider> =
        Arc::new(LocalWorkspaceProvider::new(ws_config));

    let targets_loaded = match &config_path {
        Some(path) => TargetGraph::from_toml_file(path)?.targets().len(),
        None => 0,
    };

    let pool = WarmWorkerPool::new(WorkerPoolConfig::new(concurrency), cas, workspace_provider)?;

    let report = WorkerStartupReport {
        version: env!("CARGO_PKG_VERSION"),
        cas_dir,
        cache_dir,
        workspaces_dir,
        concurrency: pool.config().concurrency,
        isolation: pool.config().default_sandbox.isolation,
        targets_loaded,
    };

    if args.json {
        let rendered = serde_json::to_string(&report)
            .map_err(|err| ForgeError::InvalidGraph(format!("JSON encode failed: {err}")))?;
        println!("{rendered}");
    } else {
        println!(
            "dvalin-worker {} ready (concurrency={}, isolation={:?}, targets_loaded={})",
            report.version, report.concurrency, report.isolation, report.targets_loaded
        );
    }

    if !args.once {
        tokio::signal::ctrl_c().await?;
    }

    pool.shutdown().await?;
    Ok(())
}
