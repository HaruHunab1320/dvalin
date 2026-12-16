//! Integration and chaos stress tests for `dvalin-sim`.

use dvalin_sim::{SimConfig, run_simulation};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hundred_agent_chaos_simulation_preserves_zero_lost_commits_and_merkle_integrity()
-> TestResult {
    let cfg = SimConfig::default()
        .with_agent_count(100)
        .with_rounds_per_agent(3)
        .with_seed(42)
        .with_conflict_probability(0.15)
        .with_sparse_checkouts(true)
        .with_repo_file_count(200);

    let report = run_simulation(cfg).await?;

    assert_eq!(report.agent_count, 100);
    assert!(
        report.cas_hit_rate > 0.99,
        "expected warm CAS hit rate > 0.99, got {:.6} (hits={}, misses={})",
        report.cas_hit_rate,
        report.cas_hits,
        report.cas_misses
    );
    assert!(
        report.workspace_setup_latency.p95_ms < 200.0,
        "expected workspace setup p95 < 200 ms, got {:.2} ms",
        report.workspace_setup_latency.p95_ms
    );
    assert_eq!(report.lost_commits, 0, "lost committed files detected");
    assert!(
        report.merkle_root_verified,
        "final refs/heads/main Merkle root failed BLAKE3 verification"
    );
    assert!(
        report.conflicts_expected_and_observed > 0,
        "expected at least one forced 3-way conflict"
    );
    assert!(
        report.lands_succeeded >= 100,
        "expected >= 100 clean landings, got {}",
        report.lands_succeeded
    );
    assert!(
        report.client_restarts > 0,
        "expected simulated mid-run client restarts"
    );
    assert!(
        report.checkout_free_queries > 0,
        "expected checkout-free queries"
    );
    Ok(())
}

#[tokio::test]
async fn deterministic_seed_replay_over_tls_yields_identical_operation_counts() -> TestResult {
    let cfg = SimConfig::default()
        .with_agent_count(16)
        .with_rounds_per_agent(2)
        .with_seed(1337)
        .with_conflict_probability(0.25)
        .with_sparse_checkouts(true)
        .with_use_tls(true)
        .with_repo_file_count(60);

    let first = run_simulation(cfg.clone()).await?;
    let second = run_simulation(cfg).await?;

    assert_eq!(first.commits_attempted, second.commits_attempted);
    assert_eq!(first.lands_succeeded, second.lands_succeeded);
    assert_eq!(
        first.conflicts_expected_and_observed,
        second.conflicts_expected_and_observed
    );
    assert_eq!(first.client_restarts, second.client_restarts);
    assert_eq!(first.checkout_free_queries, second.checkout_free_queries);
    assert_eq!(
        first.workspace_materializations,
        second.workspace_materializations
    );
    assert_eq!(first.lost_commits, 0);
    assert_eq!(second.lost_commits, 0);
    assert!(first.merkle_root_verified);
    assert!(second.merkle_root_verified);
    Ok(())
}
