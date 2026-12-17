//! Python `uv.lock` (`v1`) per-workspace-member dependency closure analyzer.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::graph::LockfileKind;
use crate::lockfile::{
    CanonicalEncoder, LockfileAnalyzer, LockfileDigestMap, LockfileError, compute_importer_digest,
    digest_bytes,
};

/// Analyzer for `uv.lock` (`version = 1`).
#[derive(Copy, Clone, Debug, Default)]
pub struct UvLockfileAnalyzer;

#[derive(Clone, Debug)]
struct UvDep {
    name: String,
    version: Option<String>,
    source: Option<toml::Value>,
    marker: Option<String>,
    extra: Option<String>,
}

struct UvPackage {
    name: String,
    version: Option<String>,
    source: Option<toml::Value>,
    canonical_source: String,
    is_workspace: bool,
    raw: toml::Value,
    edges: Vec<(u8, String, UvDep, Vec<usize>)>,
}

impl LockfileAnalyzer for UvLockfileAnalyzer {
    fn kind(&self) -> LockfileKind {
        LockfileKind::Uv
    }

    fn analyze_importers(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<LockfileDigestMap, LockfileError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|err| parse_err(format!("invalid UTF-8 in uv.lock: {err}")))?;
        let root_val: toml::Value =
            toml::from_str(text).map_err(|err| parse_err(format!("invalid TOML: {err}")))?;
        let root_tbl = root_val
            .as_table()
            .ok_or_else(|| parse_err("uv.lock root must be a TOML table"))?;

        let version = parse_uv_version(root_tbl.get("version"))?;
        let requires_python = root_tbl.get("requires-python");
        let resolution_markers = root_tbl.get("resolution-markers");
        let manifest_members = parse_manifest_members(root_tbl.get("manifest"))?;

        let raw_packages = match root_tbl.get("package") {
            None => Vec::new(),
            Some(toml::Value::Array(arr)) => arr.clone(),
            Some(_) => return Err(parse_err("`package` in uv.lock must be an array of tables")),
        };

        let mut packages = parse_and_index_packages(raw_packages, &manifest_members)?;

        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, pkg) in packages.iter().enumerate() {
            by_name.entry(pkg.name.clone()).or_default().push(idx);
        }
        for indices in by_name.values_mut() {
            indices.sort_by(|&a, &b| {
                (&packages[a].version, &packages[a].canonical_source)
                    .cmp(&(&packages[b].version, &packages[b].canonical_source))
            });
        }

        for member in &manifest_members {
            if !by_name.contains_key(member) {
                return Err(parse_err(format!(
                    "`[manifest].members` lists `{member}` which is absent from `[[package]]`"
                )));
            }
        }

        resolve_all_edges(&mut packages, &by_name)?;

        let has_explicit_workspace = packages.iter().any(|p| p.is_workspace);
        let mut importer_roots: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        if has_explicit_workspace {
            for (idx, pkg) in packages.iter().enumerate() {
                if pkg.is_workspace {
                    let list = importer_roots.entry(pkg.name.clone()).or_default();
                    if !list.is_empty() {
                        return Err(parse_err(format!(
                            "duplicate workspace member `{}` in uv.lock",
                            pkg.name
                        )));
                    }
                    list.push(idx);
                }
            }
        } else {
            for (name, indices) in &by_name {
                importer_roots.insert(name.clone(), indices.clone());
            }
        }

        let mut digests = BTreeMap::new();
        let mut encoder = CanonicalEncoder::new();
        for (importer_name, roots) in &importer_roots {
            let digest = compute_uv_importer_digest(
                version,
                requires_python,
                resolution_markers,
                importer_name,
                roots,
                &packages,
                &mut encoder,
            );
            digests.insert(importer_name.clone(), digest);
        }

        Ok(LockfileDigestMap::with_importers(
            digest_bytes(bytes),
            digests,
        ))
    }
}

fn parse_err(reason: impl Into<String>) -> LockfileError {
    LockfileError::Parse {
        kind: LockfileKind::Uv,
        reason: reason.into(),
    }
}

fn parse_uv_version(raw: Option<&toml::Value>) -> Result<i64, LockfileError> {
    match raw {
        Some(toml::Value::Integer(1)) => Ok(1),
        Some(other) => Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Uv,
            version: other.to_string(),
        }),
        None => Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Uv,
            version: "<missing>".to_owned(),
        }),
    }
}

fn parse_manifest_members(raw: Option<&toml::Value>) -> Result<BTreeSet<String>, LockfileError> {
    let Some(val) = raw else {
        return Ok(BTreeSet::new());
    };
    let tbl = val
        .as_table()
        .ok_or_else(|| parse_err("`[manifest]` in uv.lock must be a TOML table"))?;
    let Some(members_val) = tbl.get("members") else {
        return Ok(BTreeSet::new());
    };
    let arr = members_val
        .as_array()
        .ok_or_else(|| parse_err("`[manifest].members` in uv.lock must be an array"))?;
    let mut members = BTreeSet::new();
    for item in arr {
        let name = item
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| parse_err("`[manifest].members` entries must be non-empty strings"))?;
        members.insert(name.to_owned());
    }
    Ok(members)
}

fn parse_and_index_packages(
    raw_packages: Vec<toml::Value>,
    manifest_members: &BTreeSet<String>,
) -> Result<Vec<UvPackage>, LockfileError> {
    let mut seen_keys: BTreeSet<(String, Option<String>, String)> = BTreeSet::new();
    let mut packages = Vec::with_capacity(raw_packages.len());

    for raw_val in raw_packages {
        let tbl = raw_val
            .as_table()
            .ok_or_else(|| parse_err("each `[[package]]` entry in uv.lock must be a table"))?;

        let name = tbl
            .get("name")
            .and_then(toml::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| parse_err("`[[package]]` entry is missing non-empty `name`"))?
            .to_owned();

        let version = match tbl.get("version") {
            None => None,
            Some(toml::Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(parse_err(format!(
                    "`version` for package `{name}` must be a string"
                )));
            }
        };

        let source = tbl.get("source").cloned();
        let canonical_source = canonical_toml_str(source.as_ref());

        if let Some(wheels) = tbl.get("wheels")
            && !wheels.is_array()
        {
            return Err(parse_err(format!(
                "`wheels` for package `{name}` must be an array"
            )));
        }

        if !seen_keys.insert((name.clone(), version.clone(), canonical_source.clone())) {
            return Err(parse_err(format!(
                "duplicate `[[package]]` entry for `{name}`"
            )));
        }

        let source_is_workspace = source
            .as_ref()
            .and_then(toml::Value::as_table)
            .is_some_and(|src| src.contains_key("editable") || src.contains_key("virtual"));
        let is_workspace = source_is_workspace || manifest_members.contains(&name);

        let mut raw_edges = Vec::new();
        if let Some(deps_val) = tbl.get("dependencies") {
            let deps = parse_dep_list(deps_val, &name, "dependencies")?;
            for dep in deps {
                raw_edges.push((0x01, String::new(), dep, Vec::new()));
            }
        }
        for (tag, section) in [
            (0x02u8, "dev-dependencies"),
            (0x03u8, "optional-dependencies"),
        ] {
            if let Some(group_val) = tbl.get(section) {
                let group_tbl = group_val.as_table().ok_or_else(|| {
                    parse_err(format!("`{section}` under `{name}` must be a TOML table"))
                })?;
                for (group_name, list_val) in group_tbl {
                    let deps = parse_dep_list(list_val, &name, section)?;
                    for dep in deps {
                        raw_edges.push((tag, group_name.clone(), dep, Vec::new()));
                    }
                }
            }
        }

        packages.push(UvPackage {
            name,
            version,
            source,
            canonical_source,
            is_workspace,
            raw: raw_val,
            edges: raw_edges,
        });
    }

    Ok(packages)
}

fn parse_dep_list(
    val: &toml::Value,
    owner: &str,
    section: &str,
) -> Result<Vec<UvDep>, LockfileError> {
    let arr = val.as_array().ok_or_else(|| {
        parse_err(format!(
            "`{section}` under `{owner}` must be an array of dependency tables"
        ))
    })?;
    let mut deps = Vec::with_capacity(arr.len());
    for item in arr {
        let tbl = item.as_table().ok_or_else(|| {
            parse_err(format!(
                "entry in `{section}` under `{owner}` must be a TOML table"
            ))
        })?;
        let name = tbl
            .get("name")
            .and_then(toml::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                parse_err(format!(
                    "dependency entry in `{section}` under `{owner}` is missing `name`"
                ))
            })?
            .to_owned();
        let version = match tbl.get("version") {
            None => None,
            Some(toml::Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(parse_err(format!(
                    "dependency `{name}` under `{owner}` has non-string `version`"
                )));
            }
        };
        let source = tbl.get("source").cloned();
        let marker = match tbl.get("marker") {
            None => None,
            Some(toml::Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(parse_err(format!(
                    "dependency `{name}` under `{owner}` has non-string `marker`"
                )));
            }
        };
        let extra = match tbl.get("extra") {
            None => None,
            Some(toml::Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(parse_err(format!(
                    "dependency `{name}` under `{owner}` has non-string `extra`"
                )));
            }
        };
        deps.push(UvDep {
            name,
            version,
            source,
            marker,
            extra,
        });
    }
    Ok(deps)
}

fn resolve_all_edges(
    packages: &mut [UvPackage],
    by_name: &BTreeMap<String, Vec<usize>>,
) -> Result<(), LockfileError> {
    for pkg_idx in 0..packages.len() {
        let edge_count = packages[pkg_idx].edges.len();
        for edge_idx in 0..edge_count {
            let dep = packages[pkg_idx].edges[edge_idx].2.clone();
            let owner_name = &packages[pkg_idx].name;
            let candidates = by_name.get(&dep.name).ok_or_else(|| {
                parse_err(format!(
                    "unresolved dependency `{}` required by `{owner_name}`",
                    dep.name
                ))
            })?;

            let mut matched = Vec::new();
            for &cand_idx in candidates {
                let cand = &packages[cand_idx];
                if let Some(ref req_ver) = dep.version
                    && cand.version.as_deref() != Some(req_ver.as_str())
                {
                    continue;
                }
                if let Some(ref req_src) = dep.source
                    && cand.source.as_ref() != Some(req_src)
                {
                    continue;
                }
                matched.push(cand_idx);
            }

            if matched.is_empty() {
                return Err(parse_err(format!(
                    "unresolved dependency `{}` required by `{owner_name}`",
                    dep.name
                )));
            }
            packages[pkg_idx].edges[edge_idx].3 = matched;
        }
    }
    Ok(())
}

fn compute_uv_importer_digest(
    version: i64,
    requires_python: Option<&toml::Value>,
    resolution_markers: Option<&toml::Value>,
    importer: &str,
    roots: &[usize],
    packages: &[UvPackage],
    encoder: &mut CanonicalEncoder,
) -> dvalin_core::BlobId {
    let root_set: BTreeSet<usize> = roots.iter().copied().collect();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &root in roots {
        if visited.insert(root) {
            queue.push_back((root, true));
        }
    }

    while let Some((idx, is_root)) = queue.pop_front() {
        for (tag, _, _, targets) in &packages[idx].edges {
            if *tag == 0x02 && !is_root {
                continue;
            }
            for &target_idx in targets {
                if visited.insert(target_idx) {
                    queue.push_back((target_idx, false));
                }
            }
        }
    }

    let mut ordered: Vec<(usize, &UvPackage)> =
        visited.iter().map(|&idx| (idx, &packages[idx])).collect();
    ordered.sort_by(|a, b| {
        (&a.1.name, &a.1.version, &a.1.canonical_source).cmp(&(
            &b.1.name,
            &b.1.version,
            &b.1.canonical_source,
        ))
    });

    encoder.clear();
    encoder.push_u64(u64::try_from(version).unwrap_or(0));
    push_opt_toml(encoder, requires_python);
    push_opt_toml(encoder, resolution_markers);

    encoder.push_usize(roots.len());
    for &root in roots {
        let pkg = &packages[root];
        encoder.push_str(&pkg.name);
        encoder.push_opt_str(pkg.version.as_deref());
        encoder.push_str(&pkg.canonical_source);
    }

    encoder.push_usize(ordered.len());
    for (idx, pkg) in ordered {
        let include_dev = root_set.contains(&idx);
        push_uv_pkg_toml(encoder, &pkg.raw, include_dev);
        let mut sorted_edges: Vec<_> = pkg
            .edges
            .iter()
            .filter(|(tag, _, _, _)| include_dev || *tag != 0x02)
            .collect();
        sorted_edges.sort_by(|a, b| {
            (a.0, &a.1, &a.2.name, &a.2.version, &a.2.marker, &a.2.extra).cmp(&(
                b.0,
                &b.1,
                &b.2.name,
                &b.2.version,
                &b.2.marker,
                &b.2.extra,
            ))
        });
        encoder.push_usize(sorted_edges.len());
        for (tag, group, dep, _) in sorted_edges {
            encoder.push_tag(*tag);
            encoder.push_str(group);
            encoder.push_str(&dep.name);
            encoder.push_opt_str(dep.version.as_deref());
            push_opt_toml(encoder, dep.source.as_ref());
            encoder.push_opt_str(dep.marker.as_deref());
            encoder.push_opt_str(dep.extra.as_deref());
        }
    }

    compute_importer_digest(LockfileKind::Uv, importer, encoder.as_bytes())
}

fn push_uv_pkg_toml(encoder: &mut CanonicalEncoder, raw: &toml::Value, include_dev: bool) {
    if include_dev {
        encoder.push_toml_value(raw);
        return;
    }
    if let Some(tbl) = raw.as_table() {
        encoder.push_tag(0x07);
        let filtered: Vec<(&String, &toml::Value)> = tbl
            .iter()
            .filter(|(k, _)| k.as_str() != "dev-dependencies")
            .collect();
        encoder.push_usize(filtered.len());
        for (k, v) in filtered {
            encoder.push_str(k);
            encoder.push_toml_value(v);
        }
    } else {
        encoder.push_toml_value(raw);
    }
}

fn push_opt_toml(encoder: &mut CanonicalEncoder, val: Option<&toml::Value>) {
    match val {
        None => encoder.push_tag(0x00),
        Some(v) => {
            encoder.push_tag(0x01);
            encoder.push_toml_value(v);
        }
    }
}

fn canonical_toml_str(val: Option<&toml::Value>) -> String {
    let Some(v) = val else {
        return String::new();
    };
    let mut enc = CanonicalEncoder::new();
    enc.push_toml_value(v);
    blake3::hash(enc.as_bytes()).to_hex().to_string()
}
