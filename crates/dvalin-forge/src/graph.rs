//! Target dependency graph parser (`dvalin.toml`) and deterministic topological scheduler.

use core::cmp::Reverse;
use core::fmt;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::path::Path;
use std::sync::OnceLock;

use dvalin_core::{CanonicalPath, DvalinError};
use globset::{Candidate, Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{ForgeError, Result};

/// Default repository-relative path to the Forge manifest.
pub const DEFAULT_CONFIG_PATH: &str = "dvalin.toml";

const DEFAULT_TOOLCHAIN_DOMAIN: &[u8] = b"dvalin:forge:toolchain:default:v1\0";
const MAX_TARGET_NAME_LEN: usize = 128;

/// Execution scheduling tier for a CI target.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TargetTier {
    /// Latency-sensitive checks (formatting, lints, fast unit tests).
    #[default]
    #[serde(alias = "Fast", alias = "FAST")]
    Fast,
    /// Resource-intensive suites (integration tests, full builds, chaos simulations).
    #[serde(alias = "Heavy", alias = "HEAVY")]
    Heavy,
}

impl fmt::Display for TargetTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fast => f.write_str("fast"),
            Self::Heavy => f.write_str("heavy"),
        }
    }
}

impl FromStr for TargetTier {
    type Err = ForgeError;

    fn from_str(raw: &str) -> Result<Self> {
        if raw.eq_ignore_ascii_case("fast") {
            Ok(Self::Fast)
        } else if raw.eq_ignore_ascii_case("heavy") {
            Ok(Self::Heavy)
        } else {
            Err(ForgeError::InvalidGraph(format!(
                "unknown target tier `{raw}` (expected `fast` or `heavy`)"
            )))
        }
    }
}

/// Repository-wide Forge defaults parsed from the `[forge]` section of `dvalin.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ForgeMetadata {
    /// Default toolchain digest applied to targets that omit `toolchain_hash`.
    pub toolchain_hash: Option<String>,
    /// Optional default timeout in seconds applied when a target omits `timeout_secs`.
    pub default_timeout_secs: Option<u64>,
    /// Optional repository-relative path of the Forge config file (defaults to `dvalin.toml`).
    pub config_path: Option<String>,
}

/// Raw target definition deserialized from `[targets.<name>]` in `dvalin.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetConfig {
    /// Scheduling tier (`fast` or `heavy`; defaults to `fast`).
    #[serde(default)]
    pub tier: TargetTier,
    /// Glob patterns matching repository paths that invalidate this target.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Names of upstream targets this target depends on.
    #[serde(default)]
    pub deps: Vec<String>,
    /// Optional toolchain digest overriding `[forge].toolchain_hash`.
    pub toolchain_hash: Option<String>,
    /// Command and arguments executed for this target (must be non-empty).
    pub command: Vec<String>,
    /// Optional environment variable allowlist exposed to the target command.
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    /// Optional declared output file paths or glob patterns.
    #[serde(default)]
    pub outputs: Vec<String>,
    /// Optional execution timeout in seconds.
    pub timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
struct NamedTargetConfig {
    name: String,
    #[serde(flatten)]
    config: TargetConfig,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TargetsSection {
    Table(BTreeMap<String, TargetConfig>),
    Array(Vec<NamedTargetConfig>),
}

fn deserialize_targets<'de, D>(
    deserializer: D,
) -> core::result::Result<BTreeMap<String, TargetConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    match TargetsSection::deserialize(deserializer)? {
        TargetsSection::Table(map) => Ok(map),
        TargetsSection::Array(items) => {
            let mut map = BTreeMap::new();
            for item in items {
                if map.insert(item.name.clone(), item.config).is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate target `{}` in [[targets]] array",
                        item.name
                    )));
                }
            }
            Ok(map)
        }
    }
}

/// Deserialized `dvalin.toml` manifest before graph validation and glob compilation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ForgeConfig {
    /// Global Forge defaults (`[forge]`).
    pub forge: ForgeMetadata,
    /// Map of target name to target configuration (`[targets.<name>]` or `[[targets]]`).
    #[serde(deserialize_with = "deserialize_targets")]
    pub targets: BTreeMap<String, TargetConfig>,
}

impl ForgeConfig {
    /// Parses a `dvalin.toml` manifest from a TOML string slice.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::TomlParse`] if the input is invalid TOML or violates the config schema.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        Ok(toml::from_str(input)?)
    }

    /// Reads and parses a `dvalin.toml` manifest from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::Io`] if reading the file fails, or [`ForgeError::TomlParse`] on invalid TOML.
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }
}

/// Validated and resolved target node inside a [`TargetGraph`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSpec {
    /// Unique validated target identifier.
    pub name: String,
    /// Scheduling tier (`Fast` or `Heavy`).
    pub tier: TargetTier,
    /// Normalized source glob patterns.
    pub sources: Vec<String>,
    /// Deduplicated, lexicographically sorted upstream dependency names.
    pub deps: Vec<String>,
    /// Resolved toolchain digest (target override, `[forge]` default, or deterministic fallback).
    pub toolchain_hash: String,
    /// Non-empty command argv vector.
    pub command: Vec<String>,
    /// Allowed environment variable names.
    pub env_allowlist: Vec<String>,
    /// Declared output file paths or glob patterns.
    pub outputs: Vec<String>,
    /// Effective timeout in seconds (`target.timeout_secs` or `[forge].default_timeout_secs`).
    pub timeout_secs: Option<u64>,
}

/// Compiled glob index partitioned by exact literals and static directory prefixes so path
/// matching stays `O(depth)` in the target graph size even with hundreds of targets.
#[derive(Clone, Debug)]
struct GlobBucket {
    set: GlobSet,
    glob_to_targets: Vec<Vec<usize>>,
}

impl GlobBucket {
    fn from_entries(entries: BTreeMap<String, (Glob, Vec<usize>)>) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        let mut glob_to_targets = Vec::with_capacity(entries.len());
        for (_pattern, (glob, target_indices)) in entries {
            builder.add(glob);
            glob_to_targets.push(target_indices);
        }
        let set = builder.build().map_err(|err| {
            ForgeError::InvalidGraph(format!("failed to compile source glob set: {err}"))
        })?;
        Ok(Self {
            set,
            glob_to_targets,
        })
    }

    fn match_into_flags(
        &self,
        candidate: &Candidate<'_>,
        glob_matches: &mut Vec<usize>,
        target_flags: &mut [bool],
    ) {
        self.set.matches_candidate_into(candidate, glob_matches);
        for &glob_idx in glob_matches.iter() {
            for &target_idx in &self.glob_to_targets[glob_idx] {
                target_flags[target_idx] = true;
            }
        }
    }

    fn match_collect(
        &self,
        candidate: &Candidate<'_>,
        glob_matches: &mut Vec<usize>,
        out_targets: &mut Vec<usize>,
    ) {
        self.set.matches_candidate_into(candidate, glob_matches);
        for &glob_idx in glob_matches.iter() {
            out_targets.extend_from_slice(&self.glob_to_targets[glob_idx]);
        }
    }

    fn matches_target(&self, candidate: &Candidate<'_>, target_idx: usize) -> bool {
        let mut glob_matches = Vec::new();
        self.set
            .matches_candidate_into(candidate, &mut glob_matches);
        glob_matches.into_iter().any(|glob_idx| {
            self.glob_to_targets[glob_idx]
                .binary_search(&target_idx)
                .is_ok()
        })
    }
}

#[derive(Clone, Debug)]
struct SourceGlobIndex {
    exact_literals: HashMap<String, Vec<usize>>,
    root_bucket: Option<GlobBucket>,
    prefix_buckets: HashMap<String, GlobBucket>,
}

impl SourceGlobIndex {
    fn build(compiled_globs: BTreeMap<String, (Glob, Vec<usize>)>) -> Result<Self> {
        let mut exact_literals: HashMap<String, Vec<usize>> = HashMap::new();
        let mut root_entries: BTreeMap<String, (Glob, Vec<usize>)> = BTreeMap::new();
        let mut prefix_entries: BTreeMap<String, BTreeMap<String, (Glob, Vec<usize>)>> =
            BTreeMap::new();

        for (pattern, (glob, target_indices)) in compiled_globs {
            match static_glob_dir_prefix(&pattern) {
                (true, _) => {
                    exact_literals.insert(pattern, target_indices);
                }
                (false, Some(dir_prefix)) => {
                    prefix_entries
                        .entry(dir_prefix.to_owned())
                        .or_default()
                        .insert(pattern, (glob, target_indices));
                }
                (false, None) => {
                    root_entries.insert(pattern, (glob, target_indices));
                }
            }
        }

        let root_bucket = if root_entries.is_empty() {
            None
        } else {
            Some(GlobBucket::from_entries(root_entries)?)
        };

        let mut prefix_buckets = HashMap::with_capacity(prefix_entries.len());
        for (dir_prefix, entries) in prefix_entries {
            prefix_buckets.insert(dir_prefix, GlobBucket::from_entries(entries)?);
        }

        Ok(Self {
            exact_literals,
            root_bucket,
            prefix_buckets,
        })
    }

    fn match_path_into(
        &self,
        path: &CanonicalPath,
        glob_matches: &mut Vec<usize>,
        target_flags: &mut [bool],
    ) {
        let raw = path.as_str();
        if let Some(targets) = self.exact_literals.get(raw) {
            for &target_idx in targets {
                target_flags[target_idx] = true;
            }
        }

        let need_candidate = self.root_bucket.is_some() || !self.prefix_buckets.is_empty();
        if !need_candidate {
            return;
        }
        let candidate = Candidate::new(raw);

        if let Some(root) = &self.root_bucket {
            root.match_into_flags(&candidate, glob_matches, target_flags);
        }
        if !self.prefix_buckets.is_empty() {
            for (idx, byte) in raw.bytes().enumerate() {
                if byte == b'/'
                    && let Some(bucket) = self.prefix_buckets.get(&raw[..idx])
                {
                    bucket.match_into_flags(&candidate, glob_matches, target_flags);
                }
            }
        }
    }

    fn match_path_collect(
        &self,
        path: &CanonicalPath,
        glob_matches: &mut Vec<usize>,
        out_targets: &mut Vec<usize>,
    ) {
        out_targets.clear();
        let raw = path.as_str();
        if let Some(targets) = self.exact_literals.get(raw) {
            out_targets.extend_from_slice(targets);
        }

        let need_candidate = self.root_bucket.is_some() || !self.prefix_buckets.is_empty();
        if need_candidate {
            let candidate = Candidate::new(raw);
            if let Some(root) = &self.root_bucket {
                root.match_collect(&candidate, glob_matches, out_targets);
            }
            if !self.prefix_buckets.is_empty() {
                for (idx, byte) in raw.bytes().enumerate() {
                    if byte == b'/'
                        && let Some(bucket) = self.prefix_buckets.get(&raw[..idx])
                    {
                        bucket.match_collect(&candidate, glob_matches, out_targets);
                    }
                }
            }
        }

        out_targets.sort_unstable();
        out_targets.dedup();
    }

    fn target_matches_path(&self, target_idx: usize, path: &CanonicalPath) -> bool {
        let raw = path.as_str();
        if let Some(targets) = self.exact_literals.get(raw)
            && targets.binary_search(&target_idx).is_ok()
        {
            return true;
        }

        let need_candidate = self.root_bucket.is_some() || !self.prefix_buckets.is_empty();
        if !need_candidate {
            return false;
        }
        let candidate = Candidate::new(raw);

        if let Some(root) = &self.root_bucket
            && root.matches_target(&candidate, target_idx)
        {
            return true;
        }
        if !self.prefix_buckets.is_empty() {
            for (idx, byte) in raw.bytes().enumerate() {
                if byte == b'/'
                    && let Some(bucket) = self.prefix_buckets.get(&raw[..idx])
                    && bucket.matches_target(&candidate, target_idx)
                {
                    return true;
                }
            }
        }
        false
    }
}

/// Validated acyclic CI target graph with precompiled source glob matching and topological order.
///
/// # Examples
///
/// ```
/// use dvalin_forge::graph::TargetGraph;
///
/// let toml = r#"
/// [targets.core]
/// sources = ["crates/core/**/*.rs"]
/// command = ["cargo", "test", "-p", "core"]
///
/// [targets.app]
/// deps = ["core"]
/// sources = ["crates/app/**/*.rs"]
/// command = ["cargo", "test", "-p", "app"]
/// "#;
///
/// let graph = TargetGraph::from_toml_str(toml)?;
/// assert_eq!(graph.topo_names(), vec!["core", "app"]);
/// # Ok::<(), dvalin_forge::ForgeError>(())
/// ```
#[derive(Clone, Debug)]
pub struct TargetGraph {
    metadata: ForgeMetadata,
    config_path: Option<CanonicalPath>,
    targets: Vec<TargetSpec>,
    name_to_idx: BTreeMap<String, usize>,
    dependencies_names: Vec<Vec<String>>,
    dependencies_idx: Vec<Vec<usize>>,
    dependents_names: Vec<Vec<String>>,
    dependents_idx: Vec<Vec<usize>>,
    topo_indices: Vec<usize>,
    source_index: SourceGlobIndex,
}

impl TargetGraph {
    /// Parses a `dvalin.toml` manifest string and validates the full [`TargetGraph`].
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError`] if TOML parsing fails, any target configuration or glob pattern is
    /// invalid, a dependency is missing, or the dependency graph contains a cycle.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let config = ForgeConfig::from_toml_str(input)?;
        Self::from_config(config)
    }

    /// Reads a `dvalin.toml` manifest from `path` and validates the full [`TargetGraph`].
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError`] if reading fails, TOML parsing fails, or graph validation fails.
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let config = ForgeConfig::from_toml_file(path)?;
        Self::from_config(config)
    }

    /// Validates a parsed [`ForgeConfig`], compiles all source globs, detects dependency cycles,
    /// and computes the deterministic dependencies-first topological order.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ForgeError::InvalidTargetName`] if a target name violates naming rules
    /// - [`ForgeError::InvalidTarget`] if `command` is empty or options are invalid
    /// - [`ForgeError::MissingDependency`] if a declared dependency does not exist
    /// - [`ForgeError::InvalidGlob`] if any source or output glob pattern fails compilation
    /// - [`ForgeError::DependencyCycle`] if any dependency cycle is present
    /// - [`ForgeError::InvalidPath`] if `[forge].config_path` is invalid
    pub fn from_config(config: ForgeConfig) -> Result<Self> {
        let metadata = validate_metadata(config.forge)?;
        let config_path = metadata
            .config_path
            .as_deref()
            .map(normalize_repo_path)
            .transpose()?;

        let default_toolchain = metadata
            .toolchain_hash
            .clone()
            .unwrap_or_else(default_toolchain_hash);

        let mut targets = Vec::with_capacity(config.targets.len());
        let mut name_to_idx = BTreeMap::new();
        let mut raw_deps_per_target = Vec::with_capacity(config.targets.len());
        let mut compiled_globs: BTreeMap<String, (Glob, Vec<usize>)> = BTreeMap::new();

        for (idx, (name, raw)) in config.targets.into_iter().enumerate() {
            validate_target_name(&name)?;
            let spec = validate_and_resolve_target(
                &name,
                raw,
                &default_toolchain,
                metadata.default_timeout_secs,
                &mut compiled_globs,
                idx,
            )?;
            raw_deps_per_target.push(spec.deps.clone());
            name_to_idx.insert(name, idx);
            targets.push(spec);
        }

        let (dependencies_names, dependencies_idx, dependents_names, dependents_idx) =
            build_adjacency(&targets, &name_to_idx, &raw_deps_per_target)?;

        detect_cycles(&targets, &dependencies_idx)?;
        let topo_indices = compute_topo_order(&dependencies_idx, &dependents_idx)?;

        let source_index = SourceGlobIndex::build(compiled_globs)?;

        Ok(Self {
            metadata,
            config_path,
            targets,
            name_to_idx,
            dependencies_names,
            dependencies_idx,
            dependents_names,
            dependents_idx,
            topo_indices,
            source_index,
        })
    }

    /// Returns global Forge metadata from `[forge]`.
    #[must_use]
    pub const fn metadata(&self) -> &ForgeMetadata {
        &self.metadata
    }

    /// Returns the validated custom manifest path from `[forge].config_path`, if configured.
    #[must_use]
    pub const fn config_path(&self) -> Option<&CanonicalPath> {
        self.config_path.as_ref()
    }

    /// Returns the total number of targets in the graph.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.targets.len()
    }

    /// Returns `true` if the graph contains zero targets.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// Returns `true` if a target named `name` exists in the graph.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.name_to_idx.contains_key(name)
    }

    /// Looks up a target specification by exact name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&TargetSpec> {
        self.name_to_idx.get(name).map(|&idx| &self.targets[idx])
    }

    /// Returns all targets in lexicographical order by target name.
    #[must_use]
    pub fn targets(&self) -> &[TargetSpec] {
        &self.targets
    }

    /// Returns all targets in deterministic dependencies-first topological order.
    ///
    /// Any target `B` that depends on `A` always appears strictly after `A`, with ties among
    /// ready targets broken in ascending lexicographical name order.
    #[must_use]
    pub fn topo_order(&self) -> Vec<&TargetSpec> {
        self.topo_indices
            .iter()
            .map(|&idx| &self.targets[idx])
            .collect()
    }

    /// Returns target names in deterministic dependencies-first topological order.
    #[must_use]
    pub fn topo_names(&self) -> Vec<&str> {
        self.topo_indices
            .iter()
            .map(|&idx| self.targets[idx].name.as_str())
            .collect()
    }

    /// Returns the sorted direct dependencies of `target`, or `None` if `target` is unknown.
    #[must_use]
    pub fn dependencies_of(&self, target: &str) -> Option<&[String]> {
        self.name_to_idx
            .get(target)
            .map(|&idx| self.dependencies_names[idx].as_slice())
    }

    /// Returns the sorted direct reverse dependents of `target`, or `None` if `target` is unknown.
    #[must_use]
    pub fn dependents_of(&self, target: &str) -> Option<&[String]> {
        self.name_to_idx
            .get(target)
            .map(|&idx| self.dependents_names[idx].as_slice())
    }

    /// Returns all targets matching `tier` in deterministic topological order.
    #[must_use]
    pub fn targets_for_tier(&self, tier: TargetTier) -> Vec<&TargetSpec> {
        self.topo_indices
            .iter()
            .map(|&idx| &self.targets[idx])
            .filter(|spec| spec.tier == tier)
            .collect()
    }

    /// Computes the full transitive closure of `seeds` plus all downstream reverse dependents
    /// in deterministic topological order.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::UnknownTarget`] if any seed target does not exist in the graph.
    pub fn transitive_dependents<I, S>(&self, seeds: I) -> Result<Vec<&TargetSpec>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut affected = vec![false; self.targets.len()];
        for seed in seeds {
            let name = seed.as_ref();
            let idx = self
                .name_to_idx
                .get(name)
                .copied()
                .ok_or_else(|| ForgeError::UnknownTarget(name.to_owned()))?;
            affected[idx] = true;
        }
        self.propagate_dependents(&mut affected);
        Ok(self
            .topo_indices
            .iter()
            .copied()
            .filter(|&idx| affected[idx])
            .map(|idx| &self.targets[idx])
            .collect())
    }

    /// Returns `true` if `path` matches any compiled source glob of `target`.
    ///
    /// # Errors
    ///
    /// Returns [`ForgeError::UnknownTarget`] if `target` does not exist in the graph.
    pub fn target_matches_path(&self, target: &str, path: &CanonicalPath) -> Result<bool> {
        let target_idx = self
            .name_to_idx
            .get(target)
            .copied()
            .ok_or_else(|| ForgeError::UnknownTarget(target.to_owned()))?;
        Ok(self.source_index.target_matches_path(target_idx, path))
    }

    pub(crate) fn target_index(&self, name: &str) -> Option<usize> {
        self.name_to_idx.get(name).copied()
    }

    pub(crate) fn topo_indices(&self) -> &[usize] {
        &self.topo_indices
    }

    pub(crate) fn dependencies_indices(&self, idx: usize) -> &[usize] {
        &self.dependencies_idx[idx]
    }

    pub(crate) fn match_path_into(
        &self,
        path: &CanonicalPath,
        glob_matches: &mut Vec<usize>,
        target_flags: &mut [bool],
    ) {
        self.source_index
            .match_path_into(path, glob_matches, target_flags);
    }

    pub(crate) fn match_path_collect(
        &self,
        path: &CanonicalPath,
        glob_matches: &mut Vec<usize>,
        out_targets: &mut Vec<usize>,
    ) {
        self.source_index
            .match_path_collect(path, glob_matches, out_targets);
    }

    pub(crate) fn propagate_dependents(&self, affected: &mut [bool]) {
        // Because `topo_indices` is strictly dependencies-first, every reverse dependent of
        // `target_idx` appears strictly later in `topo_indices`, yielding full closure in one pass.
        for &target_idx in &self.topo_indices {
            if affected[target_idx] {
                for &dep_idx in &self.dependents_idx[target_idx] {
                    affected[dep_idx] = true;
                }
            }
        }
    }
}

/// Normalizes a raw repository-relative path string into a validated [`CanonicalPath`].
///
/// Strips a single optional leading `./` prefix if present, then enforces all [`CanonicalPath`]
/// invariants (no leading/trailing `/`, no `//`, no `..`, no backslashes, no NUL/control bytes).
///
/// # Errors
///
/// Returns [`ForgeError::InvalidPath`] if `raw` cannot be normalized to a valid [`CanonicalPath`].
pub fn normalize_repo_path(raw: &str) -> Result<CanonicalPath> {
    if raw.is_empty() {
        return Err(ForgeError::InvalidPath {
            path: raw.to_owned(),
            reason: "path must not be empty".to_owned(),
        });
    }
    let trimmed = if raw == "./" {
        return Err(ForgeError::InvalidPath {
            path: raw.to_owned(),
            reason: "path must not be `./`".to_owned(),
        });
    } else {
        raw.strip_prefix("./").unwrap_or(raw)
    };

    CanonicalPath::parse(trimmed).map_err(|err| match err {
        DvalinError::InvalidPath { path, reason } => ForgeError::InvalidPath { path, reason },
        other => ForgeError::InvalidPath {
            path: raw.to_owned(),
            reason: other.to_string(),
        },
    })
}

/// Returns the host-probed fallback BLAKE3 hex digest used when neither `[forge]` nor a target
/// specifies `toolchain_hash`.
///
/// Probes `rustc -vV` (falling back to `rustc --version` or a clean host OS/arch fallback when
/// `rustc` is unavailable) and caches the result via [`OnceLock`].
#[must_use]
pub fn default_toolchain_hash() -> String {
    static DEFAULT_TOOLCHAIN_HASH: OnceLock<String> = OnceLock::new();

    DEFAULT_TOOLCHAIN_HASH
        .get_or_init(|| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(DEFAULT_TOOLCHAIN_DOMAIN);
            hasher.update(std::env::consts::OS.as_bytes());
            hasher.update(b"\0");
            hasher.update(std::env::consts::ARCH.as_bytes());
            hasher.update(b"\0");

            if let Ok(output) = std::process::Command::new("rustc").arg("-vV").output()
                && output.status.success()
                && !output.stdout.is_empty()
            {
                hasher.update(b"rustc-vV\0");
                hasher.update(&output.stdout);
            } else if let Ok(output) = std::process::Command::new("rustc")
                .arg("--version")
                .output()
                && output.status.success()
                && !output.stdout.is_empty()
            {
                hasher.update(b"rustc-version\0");
                hasher.update(&output.stdout);
            } else {
                hasher.update(b"rustc-unavailable\0");
                hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
            }

            hasher.finalize().to_hex().to_string()
        })
        .clone()
}

/// Validates a target identifier against Forge naming rules.
///
/// Target names must be `1..=128` ASCII bytes using `[A-Za-z0-9._:-]`, must not start with
/// `.` or `-`, and must not contain `..`.
///
/// # Errors
///
/// Returns [`ForgeError::InvalidTargetName`] if `name` violates any invariant.
pub fn validate_target_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_TARGET_NAME_LEN {
        return Err(ForgeError::InvalidTargetName {
            name: name.to_owned(),
            reason: format!("length must be 1..={MAX_TARGET_NAME_LEN} bytes"),
        });
    }
    if name.starts_with('.') || name.starts_with('-') || name.contains("..") {
        return Err(ForgeError::InvalidTargetName {
            name: name.to_owned(),
            reason: "must not start with `.` or `-`, or contain `..`".to_owned(),
        });
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err(ForgeError::InvalidTargetName {
            name: name.to_owned(),
            reason: "must contain only ASCII alphanumeric characters, `-`, `_`, `.`, or `:`"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_metadata(metadata: ForgeMetadata) -> Result<ForgeMetadata> {
    if let Some(ref hash) = metadata.toolchain_hash
        && hash.trim().is_empty()
    {
        return Err(ForgeError::InvalidGraph(
            "`[forge].toolchain_hash` must not be blank".to_owned(),
        ));
    }
    if metadata.default_timeout_secs == Some(0) {
        return Err(ForgeError::InvalidGraph(
            "`[forge].default_timeout_secs` must be greater than zero".to_owned(),
        ));
    }
    Ok(metadata)
}

fn validate_and_resolve_target(
    name: &str,
    raw: TargetConfig,
    default_toolchain: &str,
    default_timeout_secs: Option<u64>,
    compiled_globs: &mut BTreeMap<String, (Glob, Vec<usize>)>,
    target_idx: usize,
) -> Result<TargetSpec> {
    if raw.command.is_empty() {
        return Err(ForgeError::InvalidTarget {
            target: name.to_owned(),
            reason: "`command` must not be empty".to_owned(),
        });
    }
    if raw.command[0].trim().is_empty() {
        return Err(ForgeError::InvalidTarget {
            target: name.to_owned(),
            reason: "`command[0]` executable must not be blank".to_owned(),
        });
    }
    if raw.timeout_secs == Some(0) {
        return Err(ForgeError::InvalidTarget {
            target: name.to_owned(),
            reason: "`timeout_secs` must be greater than zero".to_owned(),
        });
    }

    let toolchain_hash = match raw.toolchain_hash {
        Some(hash) => {
            if hash.trim().is_empty() {
                return Err(ForgeError::InvalidTarget {
                    target: name.to_owned(),
                    reason: "`toolchain_hash` must not be blank".to_owned(),
                });
            }
            hash
        }
        None => default_toolchain.to_owned(),
    };

    for env_var in &raw.env_allowlist {
        if env_var.trim().is_empty() || env_var.contains('=') || env_var.contains('\0') {
            return Err(ForgeError::InvalidTarget {
                target: name.to_owned(),
                reason: format!("invalid environment variable `{env_var}` in `env_allowlist`"),
            });
        }
    }

    let mut normalized_sources = Vec::with_capacity(raw.sources.len());
    for pattern in raw.sources {
        let (norm, glob) = compile_glob_pattern(name, &pattern)?;
        let entry = compiled_globs
            .entry(norm.clone())
            .or_insert_with(|| (glob, Vec::new()));
        if entry.1.last().copied() != Some(target_idx) {
            entry.1.push(target_idx);
        }
        normalized_sources.push(norm);
    }

    let mut normalized_outputs = Vec::with_capacity(raw.outputs.len());
    for pattern in raw.outputs {
        let (norm, _glob) = compile_glob_pattern(name, &pattern)?;
        normalized_outputs.push(norm);
    }

    let unique_deps: BTreeSet<String> = raw.deps.into_iter().collect();
    let deps: Vec<String> = unique_deps.into_iter().collect();

    Ok(TargetSpec {
        name: name.to_owned(),
        tier: raw.tier,
        sources: normalized_sources,
        deps,
        toolchain_hash,
        command: raw.command,
        env_allowlist: raw.env_allowlist,
        outputs: normalized_outputs,
        timeout_secs: raw.timeout_secs.or(default_timeout_secs),
    })
}

fn compile_glob_pattern(target: &str, raw: &str) -> Result<(String, Glob)> {
    if raw.trim().is_empty() {
        return Err(ForgeError::InvalidTarget {
            target: target.to_owned(),
            reason: "glob pattern must not be empty".to_owned(),
        });
    }
    if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(ForgeError::InvalidTarget {
            target: target.to_owned(),
            reason: format!("glob pattern `{raw}` contains NUL or ASCII control characters"),
        });
    }
    let normalized = if raw == "./" {
        return Err(ForgeError::InvalidTarget {
            target: target.to_owned(),
            reason: "glob pattern must not be `./`".to_owned(),
        });
    } else {
        raw.strip_prefix("./").unwrap_or(raw)
    };
    if normalized.starts_with('/') {
        return Err(ForgeError::InvalidTarget {
            target: target.to_owned(),
            reason: format!("glob pattern `{raw}` must be repository-relative (no leading `/`)"),
        });
    }

    let glob = GlobBuilder::new(normalized)
        .literal_separator(true)
        .build()
        .map_err(|source| ForgeError::InvalidGlob {
            target: target.to_owned(),
            pattern: raw.to_owned(),
            source,
        })?;
    Ok((normalized.to_owned(), glob))
}

type AdjacencyBundle = (
    Vec<Vec<String>>,
    Vec<Vec<usize>>,
    Vec<Vec<String>>,
    Vec<Vec<usize>>,
);

fn build_adjacency(
    targets: &[TargetSpec],
    name_to_idx: &BTreeMap<String, usize>,
    raw_deps_per_target: &[Vec<String>],
) -> Result<AdjacencyBundle> {
    let n = targets.len();
    let mut dependencies_names = vec![Vec::new(); n];
    let mut dependencies_idx = vec![Vec::new(); n];
    let mut dependents_names = vec![Vec::new(); n];
    let mut dependents_idx = vec![Vec::new(); n];

    for (idx, dep_names) in raw_deps_per_target.iter().enumerate() {
        let target_name = &targets[idx].name;
        let mut dep_indices = Vec::with_capacity(dep_names.len());
        let mut resolved_names = Vec::with_capacity(dep_names.len());

        for dep_name in dep_names {
            let dep_idx = name_to_idx.get(dep_name).copied().ok_or_else(|| {
                ForgeError::MissingDependency {
                    target: target_name.clone(),
                    dependency: dep_name.clone(),
                }
            })?;
            dep_indices.push(dep_idx);
            resolved_names.push(dep_name.clone());
            dependents_idx[dep_idx].push(idx);
            dependents_names[dep_idx].push(target_name.clone());
        }

        dependencies_idx[idx] = dep_indices;
        dependencies_names[idx] = resolved_names;
    }

    Ok((
        dependencies_names,
        dependencies_idx,
        dependents_names,
        dependents_idx,
    ))
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum VisitState {
    Unvisited,
    Visiting,
    Visited,
}

fn detect_cycles(targets: &[TargetSpec], dependencies_idx: &[Vec<usize>]) -> Result<()> {
    let mut state = vec![VisitState::Unvisited; targets.len()];
    let mut stack = Vec::new();

    for start in 0..targets.len() {
        if state[start] == VisitState::Unvisited {
            dfs_cycle(start, targets, dependencies_idx, &mut state, &mut stack)?;
        }
    }
    Ok(())
}

fn dfs_cycle(
    node: usize,
    targets: &[TargetSpec],
    dependencies_idx: &[Vec<usize>],
    state: &mut [VisitState],
    stack: &mut Vec<usize>,
) -> Result<()> {
    state[node] = VisitState::Visiting;
    stack.push(node);

    for &dep in &dependencies_idx[node] {
        match state[dep] {
            VisitState::Unvisited => {
                dfs_cycle(dep, targets, dependencies_idx, state, stack)?;
            }
            VisitState::Visiting => {
                let start_pos = stack.iter().position(|&item| item == dep).unwrap_or(0);
                let mut cycle: Vec<String> = stack[start_pos..]
                    .iter()
                    .map(|&idx| targets[idx].name.clone())
                    .collect();
                cycle.push(targets[dep].name.clone());
                return Err(ForgeError::DependencyCycle { cycle });
            }
            VisitState::Visited => {}
        }
    }

    stack.pop();
    state[node] = VisitState::Visited;
    Ok(())
}

fn compute_topo_order(
    dependencies_idx: &[Vec<usize>],
    dependents_idx: &[Vec<usize>],
) -> Result<Vec<usize>> {
    let n = dependencies_idx.len();
    let mut in_degree: Vec<usize> = dependencies_idx.iter().map(Vec::len).collect();
    let mut ready = BinaryHeap::new();

    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push(Reverse(idx));
        }
    }

    let mut order = Vec::with_capacity(n);
    while let Some(Reverse(idx)) = ready.pop() {
        order.push(idx);
        for &dependent in &dependents_idx[idx] {
            in_degree[dependent] -= 1;
            if in_degree[dependent] == 0 {
                ready.push(Reverse(dependent));
            }
        }
    }

    if order.len() != n {
        return Err(ForgeError::InvalidGraph(
            "topological ordering did not cover all targets".to_owned(),
        ));
    }

    Ok(order)
}

fn static_glob_dir_prefix(pattern: &str) -> (bool, Option<&str>) {
    let mut last_safe_slash = None;
    let mut saw_meta = false;

    for (idx, byte) in pattern.bytes().enumerate() {
        if matches!(byte, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\') {
            saw_meta = true;
            break;
        }
        if byte == b'/' {
            last_safe_slash = Some(idx);
        }
    }

    if !saw_meta {
        return (true, None);
    }

    let prefix = last_safe_slash
        .filter(|&pos| pos > 0)
        .map(|pos| &pattern[..pos])
        .filter(|p| !p.ends_with('/') && !p.contains("//"));
    (false, prefix)
}
