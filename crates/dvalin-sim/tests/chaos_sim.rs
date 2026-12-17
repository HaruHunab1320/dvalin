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
    assert_eq!(
        report.cas_ram_hits.saturating_add(report.cas_disk_hits),
        report.cas_hits,
        "cas_hits must equal cas_ram_hits + cas_disk_hits"
    );
    assert!(
        report.cas_ram_hits > 0,
        "expected RAM-LRU CAS hits > 0, got {}",
        report.cas_ram_hits
    );
    assert!(
        report.cas_hit_rate > 0.99,
        "expected warm CAS hit rate > 0.99, got {:.6} (ram_hits={}, disk_hits={}, hits={}, misses={})",
        report.cas_hit_rate,
        report.cas_ram_hits,
        report.cas_disk_hits,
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
    assert_eq!(
        first.cas_ram_hits.saturating_add(first.cas_disk_hits),
        first.cas_hits
    );
    assert_eq!(
        second.cas_ram_hits.saturating_add(second.cas_disk_hits),
        second.cas_hits
    );
    assert!(first.cas_ram_hits > 0);
    assert!(second.cas_ram_hits > 0);
    assert_eq!(first.lost_commits, 0);
    assert_eq!(second.lost_commits, 0);
    assert!(first.merkle_root_verified);
    assert!(second.merkle_root_verified);
    Ok(())
}

#[tokio::test]
async fn report_splits_ram_lru_and_nvme_disk_hits_in_json_and_human_output() -> TestResult {
    let cfg = SimConfig::default()
        .with_agent_count(4)
        .with_rounds_per_agent(2)
        .with_seed(7)
        .with_conflict_probability(0.0)
        .with_sparse_checkouts(true)
        .with_repo_file_count(24);

    let report = run_simulation(cfg).await?;

    assert_eq!(report.lost_commits, 0);
    assert!(report.merkle_root_verified);
    assert!(report.cas_ram_hits > 0);
    assert_eq!(
        report.cas_ram_hits.saturating_add(report.cas_disk_hits),
        report.cas_hits
    );

    let json = report.to_json_pretty()?;
    assert!(json.contains("\"cas_ram_hits\":"));
    assert!(json.contains("\"cas_disk_hits\":"));
    let decoded: dvalin_sim::SimReport = serde_json::from_str(&json)?;
    assert_eq!(decoded.cas_ram_hits, report.cas_ram_hits);
    assert_eq!(decoded.cas_disk_hits, report.cas_disk_hits);
    assert_eq!(decoded.cas_hits, report.cas_hits);

    let human = report.format_human();
    assert!(human.contains(&format!("ram_hits={}", report.cas_ram_hits)));
    assert!(human.contains(&format!("disk_hits={}", report.cas_disk_hits)));
    Ok(())
}
