//! `package-lock.json` (`v2` and `v3`) per-importer dependency closure analyzer.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::Value;

use crate::graph::LockfileKind;
use crate::lockfile::{
    CanonicalEncoder, LockfileAnalyzer, LockfileDigestMap, LockfileError, compute_importer_digest,
    digest_bytes, normalize_importer_path,
};

const MAX_NPM_LINK_HOPS: usize = 32;

/// Analyzer for `package-lock.json` (`lockfileVersion` `2` and `3`).
#[derive(Copy, Clone, Debug, Default)]
pub struct NpmLockfileAnalyzer;

struct NpmPackage<'a> {
    raw: &'a Value,
    resolved: Option<&'a str>,
    link: bool,
    dependencies: BTreeMap<String, String>,
    dev_dependencies: BTreeMap<String, String>,
    optional_dependencies: BTreeMap<String, String>,
    peer_dependencies: BTreeMap<String, String>,
}

impl LockfileAnalyzer for NpmLockfileAnalyzer {
    fn kind(&self) -> LockfileKind {
        LockfileKind::Npm
    }

    fn analyze_importers(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<LockfileDigestMap, LockfileError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|err| parse_err(format!("invalid UTF-8 in package-lock.json: {err}")))?;
        let root_val: Value =
            serde_json::from_str(text).map_err(|err| parse_err(format!("invalid JSON: {err}")))?;
        let root_obj = root_val
            .as_object()
            .ok_or_else(|| parse_err("package-lock.json root must be a JSON object"))?;

        let version = parse_npm_version(root_obj.get("lockfileVersion"))?;
        let packages_obj = root_obj
            .get("packages")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                parse_err("missing or non-object `packages` map in package-lock.json")
            })?;

        let mut packages = BTreeMap::new();
        for (raw_key, raw_pkg) in packages_obj {
            let norm_key = normalize_npm_pkg_key(raw_key)?;
            let parsed = parse_npm_package(&norm_key, raw_pkg)?;
            if packages.insert(norm_key.clone(), parsed).is_some() {
                return Err(parse_err(format!(
                    "duplicate normalized package key `{norm_key}` in `packages`"
                )));
            }
        }

        let mut importer_roots = BTreeMap::new();
        for (pkg_key, pkg) in &packages {
            if is_importer_root_key(pkg_key, pkg.link) {
                let importer_id = if pkg_key.is_empty() {
                    ".".to_owned()
                } else {
                    pkg_key.clone()
                };
                importer_roots.insert(importer_id, pkg_key.clone());
            }
        }

        let mut digests = BTreeMap::new();
        let mut encoder = CanonicalEncoder::new();
        for (importer_id, pkg_key) in &importer_roots {
            let digest = compute_npm_importer_digest(
                version,
                importer_id,
                pkg_key,
                &packages,
                &mut encoder,
            )?;
            digests.insert(importer_id.clone(), digest);
        }

        Ok(LockfileDigestMap::with_importers(
            digest_bytes(bytes),
            digests,
        ))
    }
}

fn parse_err(reason: impl Into<String>) -> LockfileError {
    LockfileError::Parse {
        kind: LockfileKind::Npm,
        reason: reason.into(),
    }
}

fn parse_npm_version(raw: Option<&Value>) -> Result<u64, LockfileError> {
    match raw {
        Some(Value::Number(num)) => match num.as_u64() {
            Some(v @ (2 | 3)) => Ok(v),
            _ => Err(LockfileError::UnsupportedVersion {
                kind: LockfileKind::Npm,
                version: num.to_string(),
            }),
        },
        Some(other) => Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Npm,
            version: other.to_string(),
        }),
        None => Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Npm,
            version: "<missing>".to_owned(),
        }),
    }
}

fn normalize_npm_pkg_key(raw: &str) -> Result<String, LockfileError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw == "." || raw == "./" {
        return Err(parse_err(
            "unexpected `.` key in npm `packages`; root package must be `\"\"`",
        ));
    }
    normalize_importer_path(LockfileKind::Npm, raw)
}

fn is_importer_root_key(key: &str, is_link: bool) -> bool {
    if is_link {
        return false;
    }
    if key.is_empty() {
        return true;
    }
    !key.starts_with("node_modules/") && !key.contains("/node_modules/")
}

fn parse_npm_package<'a>(key: &str, val: &'a Value) -> Result<NpmPackage<'a>, LockfileError> {
    let obj = val
        .as_object()
        .ok_or_else(|| parse_err(format!("package entry `{key}` must be a JSON object")))?;

    let link = match obj.get("link") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(parse_err(format!(
                "`link` field in package `{key}` must be a boolean"
            )));
        }
    };

    let resolved = match obj.get("resolved") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(parse_err(format!(
                "`resolved` field in package `{key}` must be a string"
            )));
        }
    };

    Ok(NpmPackage {
        raw: val,
        resolved,
        link,
        dependencies: parse_dep_map(obj.get("dependencies"), key, "dependencies")?,
        dev_dependencies: parse_dep_map(obj.get("devDependencies"), key, "devDependencies")?,
        optional_dependencies: parse_dep_map(
            obj.get("optionalDependencies"),
            key,
            "optionalDependencies",
        )?,
        peer_dependencies: parse_dep_map(obj.get("peerDependencies"), key, "peerDependencies")?,
    })
}

fn parse_dep_map(
    raw: Option<&Value>,
    pkg_key: &str,
    section: &str,
) -> Result<BTreeMap<String, String>, LockfileError> {
    let Some(val) = raw else {
        return Ok(BTreeMap::new());
    };
    let obj = val.as_object().ok_or_else(|| {
        parse_err(format!(
            "`{section}` under `{pkg_key}` must be a JSON object"
        ))
    })?;
    let mut out = BTreeMap::new();
    for (dep_name, dep_ver) in obj {
        let ver = dep_ver.as_str().ok_or_else(|| {
            parse_err(format!(
                "`{section}.{dep_name}` under `{pkg_key}` must be a string"
            ))
        })?;
        out.insert(dep_name.clone(), ver.to_owned());
    }
    Ok(out)
}

fn resolve_npm_dep(
    from_key: &str,
    dep_name: &str,
    packages: &BTreeMap<String, NpmPackage<'_>>,
) -> Result<Option<String>, LockfileError> {
    let mut cur = from_key;
    loop {
        let candidate = if cur.is_empty() {
            format!("node_modules/{dep_name}")
        } else {
            format!("{cur}/node_modules/{dep_name}")
        };

        if packages.contains_key(&candidate) {
            return follow_npm_links(candidate, packages).map(Some);
        }

        if let Some(slash) = cur.rfind('/') {
            cur = &cur[..slash];
        } else if !cur.is_empty() {
            cur = "";
        } else {
            return Ok(None);
        }
    }
}

fn follow_npm_links(
    start_key: String,
    packages: &BTreeMap<String, NpmPackage<'_>>,
) -> Result<String, LockfileError> {
    let mut current = start_key;
    let mut seen = BTreeSet::new();

    for _ in 0..=MAX_NPM_LINK_HOPS {
        let pkg = packages
            .get(&current)
            .ok_or_else(|| parse_err(format!("missing package `{current}`")))?;
        if !pkg.link {
            return Ok(current);
        }
        if !seen.insert(current.clone()) {
            return Err(parse_err(format!(
                "symlink cycle detected at npm package `{current}`"
            )));
        }
        let target_raw = pkg.resolved.ok_or_else(|| {
            parse_err(format!(
                "workspace link entry `{current}` is missing `resolved` path"
            ))
        })?;
        let target_key = if target_raw == "." || target_raw == "./" || target_raw.is_empty() {
            String::new()
        } else {
            normalize_importer_path(LockfileKind::Npm, target_raw)?
        };
        if !packages.contains_key(&target_key) {
            return Err(parse_err(format!(
                "workspace link `{current}` points to missing entry `{target_key}`"
            )));
        }
        current = target_key;
    }

    Err(parse_err(format!(
        "npm link resolution exceeded {MAX_NPM_LINK_HOPS} hops"
    )))
}

fn compute_npm_importer_digest(
    version: u64,
    importer_id: &str,
    root_key: &str,
    packages: &BTreeMap<String, NpmPackage<'_>>,
    encoder: &mut CanonicalEncoder,
) -> Result<dvalin_core::BlobId, LockfileError> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, bool)> = VecDeque::new();
    let mut unresolved_markers: BTreeMap<String, Vec<(u8, String, String)>> = BTreeMap::new();

    visited.insert(root_key.to_owned());
    queue.push_back((root_key.to_owned(), true));

    while let Some((node_key, is_root)) = queue.pop_front() {
        let pkg = packages
            .get(&node_key)
            .ok_or_else(|| parse_err(format!("missing npm package `{node_key}`")))?;

        for (dep_name, dep_ver) in &pkg.dependencies {
            let resolved = resolve_npm_dep(&node_key, dep_name, packages)?.ok_or_else(|| {
                parse_err(format!(
                    "unresolved dependency `{dep_name}` (`{dep_ver}`) from `{node_key}`"
                ))
            })?;
            if visited.insert(resolved.clone()) {
                queue.push_back((resolved, false));
            }
        }

        if is_root {
            for (dep_name, dep_ver) in &pkg.dev_dependencies {
                let resolved =
                    resolve_npm_dep(&node_key, dep_name, packages)?.ok_or_else(|| {
                        parse_err(format!(
                            "unresolved devDependency `{dep_name}` (`{dep_ver}`) from `{node_key}`"
                        ))
                    })?;
                if visited.insert(resolved.clone()) {
                    queue.push_back((resolved, false));
                }
            }
        }

        for (tag, section) in [
            (0x01u8, &pkg.optional_dependencies),
            (0x02u8, &pkg.peer_dependencies),
        ] {
            for (dep_name, dep_ver) in section {
                if let Some(resolved) = resolve_npm_dep(&node_key, dep_name, packages)? {
                    if visited.insert(resolved.clone()) {
                        queue.push_back((resolved, false));
                    }
                } else {
                    unresolved_markers
                        .entry(node_key.clone())
                        .or_default()
                        .push((tag, dep_name.clone(), dep_ver.clone()));
                }
            }
        }
    }

    encoder.clear();
    encoder.push_u64(version);
    encoder.push_str(root_key);
    encoder.push_usize(visited.len());
    for key in &visited {
        let pkg = &packages[key];
        encoder.push_str(key);
        push_npm_pkg_json(encoder, pkg.raw, key == root_key);
        if let Some(markers) = unresolved_markers.get(key) {
            encoder.push_usize(markers.len());
            for (tag, name, ver) in markers {
                encoder.push_tag(*tag);
                encoder.push_str(name);
                encoder.push_str(ver);
            }
        } else {
            encoder.push_usize(0);
        }
    }

    Ok(compute_importer_digest(
        LockfileKind::Npm,
        importer_id,
        encoder.as_bytes(),
    ))
}

fn push_npm_pkg_json(encoder: &mut CanonicalEncoder, raw: &Value, include_dev: bool) {
    if include_dev {
        encoder.push_json_value(raw);
        return;
    }
    if let Some(obj) = raw.as_object() {
        encoder.push_tag(0x05);
        let sorted: BTreeMap<&str, &Value> = obj
            .iter()
            .filter(|(k, _)| k.as_str() != "devDependencies")
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        encoder.push_usize(sorted.len());
        for (k, v) in sorted {
            encoder.push_str(k);
            encoder.push_json_value(v);
        }
    } else {
        encoder.push_json_value(raw);
    }
}
