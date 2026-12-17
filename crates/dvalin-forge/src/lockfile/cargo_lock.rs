//! `Cargo.lock` (`v3` and `v4`) per-crate dependency closure analyzer.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Deserialize;

use crate::graph::LockfileKind;
use crate::lockfile::{
    CanonicalEncoder, LockfileAnalyzer, LockfileDigestMap, LockfileError, compute_importer_digest,
    digest_bytes,
};

/// Analyzer for `Cargo.lock` (`version = 3` and `version = 4`).
#[derive(Copy, Clone, Debug, Default)]
pub struct CargoLockfileAnalyzer;

#[derive(Deserialize)]
struct RawCargoLock {
    version: Option<toml::Value>,
    #[serde(default)]
    package: Vec<RawCargoPackage>,
}

#[derive(Deserialize)]
struct RawCargoPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    replace: Option<String>,
}

struct IndexedCargoPkg {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    replace: Option<String>,
    is_workspace: bool,
    raw_deps: Vec<String>,
    resolved_deps: Vec<usize>,
}

impl LockfileAnalyzer for CargoLockfileAnalyzer {
    fn kind(&self) -> LockfileKind {
        LockfileKind::Cargo
    }

    fn analyze_importers(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<LockfileDigestMap, LockfileError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|err| parse_err(format!("invalid UTF-8 in Cargo.lock: {err}")))?;
        let raw: RawCargoLock =
            toml::from_str(text).map_err(|err| parse_err(format!("invalid TOML: {err}")))?;

        let version = parse_cargo_version(raw.version.as_ref())?;
        let packages = index_and_validate_packages(raw.package)?;

        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut workspace_by_name: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, pkg) in packages.iter().enumerate() {
            by_name.entry(pkg.name.clone()).or_default().push(idx);
            if pkg.is_workspace && workspace_by_name.insert(pkg.name.clone(), idx).is_some() {
                return Err(parse_err(format!(
                    "duplicate workspace member `{}` without source/checksum",
                    pkg.name
                )));
            }
        }

        let mut importers = BTreeMap::new();
        let mut encoder = CanonicalEncoder::new();

        for (name, indices) in &by_name {
            let roots: Vec<usize> = if let Some(&ws_idx) = workspace_by_name.get(name) {
                vec![ws_idx]
            } else {
                let mut sorted = indices.clone();
                sorted.sort_by(|&a, &b| {
                    (&packages[a].version, &packages[a].source)
                        .cmp(&(&packages[b].version, &packages[b].source))
                });
                sorted
            };

            let digest = compute_pkg_closure_digest(version, name, &roots, &packages, &mut encoder);
            importers.insert(name.clone(), digest);
        }

        Ok(LockfileDigestMap::with_importers(
            digest_bytes(bytes),
            importers,
        ))
    }
}

fn parse_err(reason: impl Into<String>) -> LockfileError {
    LockfileError::Parse {
        kind: LockfileKind::Cargo,
        reason: reason.into(),
    }
}

fn parse_cargo_version(raw: Option<&toml::Value>) -> Result<i64, LockfileError> {
    match raw {
        Some(toml::Value::Integer(v @ (3 | 4))) => Ok(*v),
        Some(other) => Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Cargo,
            version: other.to_string(),
        }),
        None => Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Cargo,
            version: "<missing>".to_owned(),
        }),
    }
}

fn index_and_validate_packages(
    raw_packages: Vec<RawCargoPackage>,
) -> Result<Vec<IndexedCargoPkg>, LockfileError> {
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_name_ver: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    let mut by_exact: BTreeMap<(String, String, Option<String>), usize> = BTreeMap::new();
    let mut packages = Vec::with_capacity(raw_packages.len());

    for (idx, raw) in raw_packages.into_iter().enumerate() {
        if raw.name.trim().is_empty() || raw.version.trim().is_empty() {
            return Err(parse_err(
                "Cargo.lock package entry has empty name or version",
            ));
        }
        let exact_key = (raw.name.clone(), raw.version.clone(), raw.source.clone());
        if by_exact.insert(exact_key, idx).is_some() {
            return Err(parse_err(format!(
                "duplicate package entry `{} {}` ({})",
                raw.name,
                raw.version,
                raw.source.as_deref().unwrap_or("workspace/path")
            )));
        }
        by_name.entry(raw.name.clone()).or_default().push(idx);
        by_name_ver
            .entry((raw.name.clone(), raw.version.clone()))
            .or_default()
            .push(idx);

        let is_workspace = raw.source.is_none() && raw.checksum.is_none();
        let mut sorted_deps = raw.dependencies;
        sorted_deps.sort();
        sorted_deps.dedup();

        packages.push(IndexedCargoPkg {
            name: raw.name,
            version: raw.version,
            source: raw.source,
            checksum: raw.checksum,
            replace: raw.replace,
            is_workspace,
            raw_deps: sorted_deps,
            resolved_deps: Vec::new(),
        });
    }

    for pkg in &mut packages {
        let mut resolved = Vec::with_capacity(pkg.raw_deps.len());
        for dep_spec in &pkg.raw_deps {
            let target =
                resolve_cargo_dep_ref(dep_spec, &pkg.name, &by_name, &by_name_ver, &by_exact)?;
            resolved.push(target);
        }
        if let Some(ref rep_spec) = pkg.replace {
            let rep_idx =
                resolve_cargo_dep_ref(rep_spec, &pkg.name, &by_name, &by_name_ver, &by_exact)?;
            resolved.push(rep_idx);
        }
        resolved.sort_unstable();
        resolved.dedup();
        pkg.resolved_deps = resolved;
    }

    Ok(packages)
}

fn resolve_cargo_dep_ref(
    dep_spec: &str,
    owner_name: &str,
    by_name: &BTreeMap<String, Vec<usize>>,
    by_name_ver: &BTreeMap<(String, String), Vec<usize>>,
    by_exact: &BTreeMap<(String, String, Option<String>), usize>,
) -> Result<usize, LockfileError> {
    let trimmed = dep_spec.trim();
    if trimmed.is_empty() {
        return Err(parse_err(format!(
            "empty dependency string in package `{owner_name}`"
        )));
    }

    let Some((name, rest)) = trimmed.split_once(' ') else {
        let candidates = by_name.get(trimmed).ok_or_else(|| {
            parse_err(format!(
                "unresolved dependency `{trimmed}` required by `{owner_name}`"
            ))
        })?;
        return match candidates.as_slice() {
            [single] => Ok(*single),
            _ => Err(parse_err(format!(
                "ambiguous dependency `{trimmed}` without version in `{owner_name}`"
            ))),
        };
    };

    let rest = rest.trim();
    if let Some((ver, src_with_paren)) = rest.split_once(" (") {
        let Some(src) = src_with_paren.strip_suffix(')') else {
            return Err(parse_err(format!(
                "malformed dependency source in `{dep_spec}` required by `{owner_name}`"
            )));
        };
        if ver.is_empty() || src.is_empty() {
            return Err(parse_err(format!(
                "empty version or source in `{dep_spec}` required by `{owner_name}`"
            )));
        }
        return by_exact
            .get(&(name.to_owned(), ver.to_owned(), Some(src.to_owned())))
            .copied()
            .ok_or_else(|| {
                parse_err(format!(
                    "unresolved dependency `{dep_spec}` required by `{owner_name}`"
                ))
            });
    }

    let candidates = by_name_ver
        .get(&(name.to_owned(), rest.to_owned()))
        .ok_or_else(|| {
            parse_err(format!(
                "unresolved dependency `{dep_spec}` required by `{owner_name}`"
            ))
        })?;
    match candidates.as_slice() {
        [single] => Ok(*single),
        _ => Err(parse_err(format!(
            "ambiguous dependency `{dep_spec}` without source in `{owner_name}`"
        ))),
    }
}

fn compute_pkg_closure_digest(
    version: i64,
    importer: &str,
    roots: &[usize],
    packages: &[IndexedCargoPkg],
    encoder: &mut CanonicalEncoder,
) -> dvalin_core::BlobId {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &root in roots {
        if visited.insert(root) {
            queue.push_back(root);
        }
    }

    while let Some(idx) = queue.pop_front() {
        for &dep_idx in &packages[idx].resolved_deps {
            if visited.insert(dep_idx) {
                queue.push_back(dep_idx);
            }
        }
    }

    let mut ordered: Vec<&IndexedCargoPkg> = visited.iter().map(|&idx| &packages[idx]).collect();
    ordered.sort_by(|a, b| (&a.name, &a.version, &a.source).cmp(&(&b.name, &b.version, &b.source)));

    encoder.clear();
    encoder.push_u64(u64::try_from(version).unwrap_or(0));
    encoder.push_usize(roots.len());
    for &root in roots {
        let pkg = &packages[root];
        encoder.push_str(&pkg.name);
        encoder.push_str(&pkg.version);
        encoder.push_opt_str(pkg.source.as_deref());
    }

    encoder.push_usize(ordered.len());
    for pkg in ordered {
        encoder.push_str(&pkg.name);
        encoder.push_str(&pkg.version);
        encoder.push_opt_str(pkg.source.as_deref());
        encoder.push_opt_str(pkg.checksum.as_deref());
        encoder.push_bool(pkg.is_workspace);
        encoder.push_opt_str(pkg.replace.as_deref());
        encoder.push_usize(pkg.raw_deps.len());
        for dep in &pkg.raw_deps {
            encoder.push_str(dep);
        }
    }

    compute_importer_digest(LockfileKind::Cargo, importer, encoder.as_bytes())
}
