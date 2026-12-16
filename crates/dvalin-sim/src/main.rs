//! Local chaos and load simulator CLI entrypoint (`dvalin-sim`).

use anyhow::{Result, bail};
use clap::Parser;
use dvalin_sim::{SimConfig, run_simulation};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "dvalin-sim",
    version,
    about = "Local zero-cost multi-agent chaos and load simulator for Dvalin"
)]
struct SimCli {
    /// Number of concurrent agents (`1..=200`).
    #[arg(long, default_value_t = 50)]
    agents: usize,

    /// Operation rounds executed per agent.
    #[arg(long, default_value_t = 3)]
    rounds: usize,

    /// Deterministic PRNG seed.
    #[arg(long, default_value_t = 42)]
    seed: u64,

    /// Probability (`0.0..=1.0`) of forced 3-way conflict storms per round.
    #[arg(long = "conflict-rate", default_value_t = 0.15)]
    conflict_rate: f64,

    /// Initial repository file count to seed.
    #[arg(long, default_value_t = 200)]
    files: usize,

    /// Enable self-signed `rustls` TLS on the in-process `dvalind` server.
    #[arg(long)]
    tls: bool,

    /// Disable sparse `CoW` checkouts (use full-tree `CoW` checkouts instead).
    #[arg(long = "no-sparse")]
    no_sparse: bool,

    /// Print the final `SimReport` as deterministic pretty JSON.
    #[arg(long)]
    json: bool,

    /// Optional minimum required warm CAS hit rate (`0.0..=1.0`).
    #[arg(long = "min-cas-hit-rate")]
    min_cas_hit_rate: Option<f64>,

    /// Optional maximum allowed p95 workspace setup latency in milliseconds.
    #[arg(long = "max-p95-ms")]
    max_p95_ms: Option<f64>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = SimCli::parse();

    if !cli.json {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    }

    let cfg = SimConfig {
        agent_count: cli.agents,
        rounds_per_agent: cli.rounds,
        seed: cli.seed,
        conflict_probability: cli.conflict_rate,
        sparse_checkouts: !cli.no_sparse,
        use_tls: cli.tls,
        repo_file_count: cli.files,
    };

    let report = run_simulation(cfg).await?;

    if cli.json {
        println!("{}", report.to_json_pretty()?);
    } else {
        println!("{}", report.format_human());
    }

    if report.lost_commits > 0 {
        bail!(
            "simulation lost {} committed file(s) from final main Merkle tree",
            report.lost_commits
        );
    }
    if !report.merkle_root_verified {
        bail!("final refs/heads/main Merkle root integrity verification failed");
    }
    if let Some(min_rate) = cli.min_cas_hit_rate
        && report.cas_hit_rate < min_rate
    {
        bail!(
            "CAS hit rate {:.6} fell below required threshold {min_rate:.6}",
            report.cas_hit_rate
        );
    }
    if let Some(max_p95) = cli.max_p95_ms
        && report.workspace_setup_latency.p95_ms > max_p95
    {
        bail!(
            "workspace setup p95 latency {:.2} ms exceeded threshold {max_p95:.2} ms",
            report.workspace_setup_latency.p95_ms
        );
    }

    Ok(())
}
