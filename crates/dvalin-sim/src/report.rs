//! Structured latency summaries, simulation reports, and deterministic formatters.

use std::fmt;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::SimError;

/// Summary statistics for observed operation latencies in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    /// Minimum observed latency in milliseconds.
    pub min_ms: f64,
    /// Median (`50th` percentile) latency in milliseconds.
    pub p50_ms: f64,
    /// `95th` percentile latency in milliseconds.
    pub p95_ms: f64,
    /// Maximum observed latency in milliseconds.
    pub max_ms: f64,
    /// Total number of latency samples recorded.
    pub samples: usize,
}

impl LatencySummary {
    /// Computes deterministic nearest-rank latency quantiles from `samples_ms`.
    #[must_use]
    pub fn from_samples_ms(samples_ms: &[f64]) -> Self {
        let mut sorted: Vec<f64> = samples_ms
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .collect();
        if sorted.is_empty() {
            return Self::default();
        }
        sorted.sort_by(f64::total_cmp);
        let n = sorted.len();
        let p50_idx = nearest_rank_index(n, 50);
        let p95_idx = nearest_rank_index(n, 95);
        Self {
            min_ms: sorted[0],
            p50_ms: sorted[p50_idx],
            p95_ms: sorted[p95_idx],
            max_ms: sorted[n - 1],
            samples: n,
        }
    }
}

const fn nearest_rank_index(sample_count: usize, percentile: usize) -> usize {
    let rank = (sample_count * percentile).div_ceil(100);
    let zero_based = rank.saturating_sub(1);
    if zero_based >= sample_count {
        sample_count.saturating_sub(1)
    } else {
        zero_based
    }
}

/// Complete telemetry and integrity verification report produced by a simulation run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SimReport {
    /// Deterministic `PRNG` seed used for the run.
    pub seed: u64,
    /// Number of concurrent simulated agents.
    pub agent_count: usize,
    /// Total executed operations across all agents.
    pub total_operations: u64,
    /// Total workspace `CoW` materializations executed.
    pub workspace_materializations: u64,
    /// Latency distribution for workspace materialization setup.
    pub workspace_setup_latency: LatencySummary,
    /// In-memory `LRU` hot-cache `CAS` read hits (`CasCacheStats::hits`).
    #[serde(default)]
    pub cas_ram_hits: u64,
    /// `NVMe` disk `CAS` read hits (`CasCacheStats::disk_hits`).
    #[serde(default)]
    pub cas_disk_hits: u64,
    /// Total `CAS` object read hits across RAM-LRU and `NVMe` disk (`cas_ram_hits + cas_disk_hits`).
    pub cas_hits: u64,
    /// Total in-memory `LRU` hot-cache `CAS` read misses (`CasCacheStats::misses`).
    pub cas_misses: u64,
    /// Warm in-memory `LRU` hot-cache hit ratio (`cas_ram_hits / (cas_ram_hits + cas_misses)`).
    pub cas_hit_rate: f64,
    /// Total checkout-free server API queries executed (`read`, `tree`, `diff`, `affected`).
    pub checkout_free_queries: u64,
    /// Total changeset commits submitted by agents.
    pub commits_attempted: u64,
    /// Total clean landings onto `refs/heads/main`.
    pub lands_succeeded: u64,
    /// Total forced 3-way conflicts expected and observed cleanly via `LandResponse::Conflicts`.
    pub conflicts_expected_and_observed: u64,
    /// Total simulated client and workspace provider restarts.
    pub client_restarts: u64,
    /// Number of landed non-conflicting changes missing from the final Merkle root (`0` expected).
    pub lost_commits: u64,
    /// Whether full-tree `BLAKE3` verification of the final `refs/heads/main` snapshot succeeded.
    pub merkle_root_verified: bool,
    /// Total simulation wall-clock elapsed time in milliseconds.
    pub elapsed_ms: f64,
    /// Sustained clean merge/land throughput in operations per second.
    pub merges_per_sec: f64,
}

impl SimReport {
    /// Serializes this [`SimReport`] to deterministic pretty-printed `JSON`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::Serialization`] if `serde_json` fails to encode the report.
    pub fn to_json_pretty(&self) -> Result<String, SimError> {
        serde_json::to_string_pretty(self).map_err(|err| SimError::Serialization(err.to_string()))
    }

    /// Formats a clean human-readable multi-line simulation summary.
    #[must_use]
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Dvalin Chaos Simulation Report (seed={})", self.seed);
        let _ = writeln!(out, "  agents:                 {}", self.agent_count);
        let _ = writeln!(out, "  total_operations:       {}", self.total_operations);
        let _ = writeln!(
            out,
            "  workspace_setups:       {} (min={:.2}ms p50={:.2}ms p95={:.2}ms max={:.2}ms)",
            self.workspace_materializations,
            self.workspace_setup_latency.min_ms,
            self.workspace_setup_latency.p50_ms,
            self.workspace_setup_latency.p95_ms,
            self.workspace_setup_latency.max_ms
        );
        let _ = writeln!(
            out,
            "  cas_cache:              hits={} (ram_hits={} disk_hits={}) misses={} hit_rate={:.4}%",
            self.cas_hits,
            self.cas_ram_hits,
            self.cas_disk_hits,
            self.cas_misses,
            self.cas_hit_rate * 100.0
        );
        let _ = writeln!(
            out,
            "  checkout_free_queries:  {}",
            self.checkout_free_queries
        );
        let _ = writeln!(out, "  commits_attempted:      {}", self.commits_attempted);
        let _ = writeln!(
            out,
            "  lands_succeeded:        {} ({:.2} merges/sec)",
            self.lands_succeeded, self.merges_per_sec
        );
        let _ = writeln!(
            out,
            "  conflicts_observed:     {}",
            self.conflicts_expected_and_observed
        );
        let _ = writeln!(out, "  client_restarts:        {}", self.client_restarts);
        let _ = writeln!(out, "  lost_commits:           {}", self.lost_commits);
        let _ = writeln!(
            out,
            "  merkle_root_verified:   {}",
            self.merkle_root_verified
        );
        let _ = write!(out, "  elapsed_ms:             {:.2}", self.elapsed_ms);
        out
    }
}

impl fmt::Display for SimReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_human())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn latency_summary_handles_empty_and_quantiles() {
        let empty = LatencySummary::from_samples_ms(&[]);
        assert_eq!(empty.samples, 0);
        assert_eq!(empty.p95_ms, 0.0);

        let samples: Vec<f64> = (1..=100).map(f64::from).collect();
        let summary = LatencySummary::from_samples_ms(&samples);
        assert_eq!(summary.samples, 100);
        assert_eq!(summary.min_ms, 1.0);
        assert_eq!(summary.p50_ms, 50.0);
        assert_eq!(summary.p95_ms, 95.0);
        assert_eq!(summary.max_ms, 100.0);
    }

    #[test]
    fn report_json_and_human_round_trip() -> TestResult {
        let report = SimReport {
            seed: 42,
            agent_count: 50,
            total_operations: 500,
            workspace_materializations: 150,
            workspace_setup_latency: LatencySummary::from_samples_ms(&[1.0, 2.0, 3.0]),
            cas_ram_hits: 950,
            cas_disk_hits: 45,
            cas_hits: 995,
            cas_misses: 50,
            cas_hit_rate: 0.95,
            checkout_free_queries: 200,
            commits_attempted: 150,
            lands_succeeded: 130,
            conflicts_expected_and_observed: 20,
            client_restarts: 25,
            lost_commits: 0,
            merkle_root_verified: true,
            elapsed_ms: 1000.0,
            merges_per_sec: 130.0,
        };
        let json = report.to_json_pretty()?;
        let decoded: SimReport = serde_json::from_str(&json)?;
        assert_eq!(decoded, report);
        assert_eq!(
            decoded.cas_ram_hits + decoded.cas_disk_hits,
            decoded.cas_hits
        );
        let human = report.format_human();
        assert!(human.contains("ram_hits=950"));
        assert!(human.contains("disk_hits=45"));
        assert!(human.contains("hits=995 (ram_hits=950 disk_hits=45)"));
        assert!(human.contains("merkle_root_verified:   true"));
        assert!(human.contains("lost_commits:           0"));

        let legacy_json = r#"{
            "seed": 42,
            "agent_count": 10,
            "total_operations": 50,
            "workspace_materializations": 10,
            "workspace_setup_latency": {
                "min_ms": 1.0,
                "p50_ms": 1.0,
                "p95_ms": 1.0,
                "max_ms": 1.0,
                "samples": 10
            },
            "cas_hits": 100,
            "cas_misses": 0,
            "cas_hit_rate": 1.0,
            "checkout_free_queries": 10,
            "commits_attempted": 10,
            "lands_succeeded": 10,
            "conflicts_expected_and_observed": 0,
            "client_restarts": 0,
            "lost_commits": 0,
            "merkle_root_verified": true,
            "elapsed_ms": 100.0,
            "merges_per_sec": 100.0
        }"#;
        let legacy: SimReport = serde_json::from_str(legacy_json)?;
        assert_eq!(legacy.cas_ram_hits, 0);
        assert_eq!(legacy.cas_disk_hits, 0);
        assert_eq!(legacy.cas_hits, 100);
        Ok(())
    }
}
