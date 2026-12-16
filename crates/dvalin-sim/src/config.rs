//! Simulation configuration and validation for `dvalin-sim`.

use serde::{Deserialize, Serialize};

use crate::SimError;

/// Minimum number of concurrent agents permitted in a simulation run.
pub const MIN_AGENT_COUNT: usize = 1;

/// Maximum number of concurrent agents permitted in a simulation run.
pub const MAX_AGENT_COUNT: usize = 200;

/// Configuration parameters for a local multi-agent chaos and load simulation.
///
/// # Examples
///
/// ```
/// use dvalin_sim::SimConfig;
///
/// let cfg = SimConfig::default();
/// assert_eq!(cfg.agent_count, 50);
/// assert!(cfg.validate().is_ok());
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SimConfig {
    /// Number of concurrent simulated agent tasks (`1..=200`).
    pub agent_count: usize,
    /// Number of operation rounds each agent executes sequentially.
    pub rounds_per_agent: usize,
    /// Deterministic `PRNG` seed controlling agent behavior and contention patterns.
    pub seed: u64,
    /// Probability (`0.0..=1.0`) that a round triggers a forced 3-way conflict storm.
    pub conflict_probability: f64,
    /// When `true`, agents materialize sparse `CoW` checkouts restricted to their assigned module.
    pub sparse_checkouts: bool,
    /// When `true`, `dvalind` serves `HTTP/2` over self-signed `rustls` `TLS`.
    pub use_tls: bool,
    /// Number of seeded files in the initial repository snapshot.
    pub repo_file_count: usize,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            agent_count: 50,
            rounds_per_agent: 3,
            seed: 42,
            conflict_probability: 0.15,
            sparse_checkouts: true,
            use_tls: false,
            repo_file_count: 200,
        }
    }
}

impl SimConfig {
    /// Validates all simulation parameters before launching the harness.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::InvalidConfig`] if `agent_count` is outside `1..=200`,
    /// `rounds_per_agent` or `repo_file_count` is `0`, or `conflict_probability` is outside
    /// `0.0..=1.0` (or non-finite).
    pub fn validate(&self) -> Result<(), SimError> {
        if !(MIN_AGENT_COUNT..=MAX_AGENT_COUNT).contains(&self.agent_count) {
            return Err(SimError::InvalidConfig(format!(
                "agent_count must be within {MIN_AGENT_COUNT}..={MAX_AGENT_COUNT}, got {}",
                self.agent_count
            )));
        }
        if self.rounds_per_agent == 0 {
            return Err(SimError::InvalidConfig(
                "rounds_per_agent must be at least 1".to_owned(),
            ));
        }
        if !self.conflict_probability.is_finite()
            || !(0.0..=1.0).contains(&self.conflict_probability)
        {
            return Err(SimError::InvalidConfig(format!(
                "conflict_probability must be finite and within 0.0..=1.0, got {}",
                self.conflict_probability
            )));
        }
        if self.repo_file_count == 0 {
            return Err(SimError::InvalidConfig(
                "repo_file_count must be at least 1".to_owned(),
            ));
        }
        Ok(())
    }

    /// Sets the number of concurrent agents (`1..=200`).
    #[must_use]
    pub const fn with_agent_count(mut self, agent_count: usize) -> Self {
        self.agent_count = agent_count;
        self
    }

    /// Sets the number of rounds per agent.
    #[must_use]
    pub const fn with_rounds_per_agent(mut self, rounds_per_agent: usize) -> Self {
        self.rounds_per_agent = rounds_per_agent;
        self
    }

    /// Sets the deterministic simulation seed.
    #[must_use]
    pub const fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Sets the per-round forced 3-way conflict probability (`0.0..=1.0`).
    #[must_use]
    pub const fn with_conflict_probability(mut self, conflict_probability: f64) -> Self {
        self.conflict_probability = conflict_probability;
        self
    }

    /// Sets whether agents use sparse `CoW` checkouts.
    #[must_use]
    pub const fn with_sparse_checkouts(mut self, sparse_checkouts: bool) -> Self {
        self.sparse_checkouts = sparse_checkouts;
        self
    }

    /// Sets whether `dvalind` uses `rustls` `TLS`.
    #[must_use]
    pub const fn with_use_tls(mut self, use_tls: bool) -> Self {
        self.use_tls = use_tls;
        self
    }

    /// Sets the initial repository file count.
    #[must_use]
    pub const fn with_repo_file_count(mut self, repo_file_count: usize) -> Self {
        self.repo_file_count = repo_file_count;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_and_rejects_out_of_bounds() {
        let cfg = SimConfig::default();
        assert!(cfg.validate().is_ok());

        assert!(SimConfig::default().with_agent_count(0).validate().is_err());
        assert!(
            SimConfig::default()
                .with_agent_count(201)
                .validate()
                .is_err()
        );
        assert!(
            SimConfig::default()
                .with_rounds_per_agent(0)
                .validate()
                .is_err()
        );
        assert!(
            SimConfig::default()
                .with_repo_file_count(0)
                .validate()
                .is_err()
        );
        assert!(
            SimConfig::default()
                .with_conflict_probability(-0.1)
                .validate()
                .is_err()
        );
        assert!(
            SimConfig::default()
                .with_conflict_probability(1.1)
                .validate()
                .is_err()
        );
        assert!(
            SimConfig::default()
                .with_conflict_probability(f64::NAN)
                .validate()
                .is_err()
        );
    }
}
