//! `pnpm-lock.yaml` (`v6` and `v9`) per-importer dependency closure analyzer.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::graph::LockfileKind;
use crate::lockfile::{
    CanonicalEncoder, LockfileAnalyzer, LockfileDigestMap, LockfileError, YamlDocument, YamlValue,
    compute_importer_digest, digest_bytes, normalize_importer_path,
};

/// Analyzer for `pnpm-lock.yaml` (`v6` and `v9`).
#[derive(Copy, Clone, Debug, Default)]
pub struct PnpmLockfileAnalyzer;

impl LockfileAnalyzer for PnpmLockfileAnalyzer {
    fn kind(&self) -> LockfileKind {
        LockfileKind::Pnpm
    }

    fn analyze_importers(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<LockfileDigestMap, LockfileError> {
        let doc = YamlDocument::parse_for_kind(LockfileKind::Pnpm, bytes)?;
        let root = doc
            .root()
            .as_map()
            .ok_or_else(|| parse_err("lockfile root must be a YAML mapping"))?;

        let (major, raw_version) = parse_pnpm_version(root)?;

        let settings = root.get("settings");
        let pnpmfile_checksum = root.get("pnpmfileChecksum");
        let pkg_ext_checksum = root.get("packageExtensionsChecksum");
        let overrides = root.get("overrides");
        let patched_deps = optional_map_section(root, "patchedDependencies")?;
        let packages = optional_map_section(root, "packages")?;
        let snapshots = optional_map_section(root, "snapshots")?;

        let importers = parse_importers(root)?;

        let ctx = PnpmContext {
            major,
            raw_version,
            settings,
            pnpmfile_checksum,
            pkg_ext_checksum,
            overrides,
            patched_deps,
            packages,
            snapshots,
            importers: &importers,
        };

        let mut digests = BTreeMap::new();
        let mut encoder = CanonicalEncoder::new();
        for importer_id in importers.keys() {
            let digest = ctx.compute_importer_digest(importer_id, &mut encoder)?;
            digests.insert(importer_id.clone(), digest);
        }

        Ok(LockfileDigestMap::with_importers(
            digest_bytes(bytes),
            digests,
        ))
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum PnpmMajor {
    V6,
    V9,
}

#[derive(Clone, Debug)]
struct ImporterDep {
    specifier: Option<String>,
    version: String,
}

#[derive(Clone, Debug, Default)]
struct ParsedImporter {
    dependencies: BTreeMap<String, ImporterDep>,
    dev_dependencies: BTreeMap<String, ImporterDep>,
    optional_dependencies: BTreeMap<String, ImporterDep>,
}

struct PnpmContext<'a> {
    major: PnpmMajor,
    raw_version: String,
    settings: Option<&'a YamlValue>,
    pnpmfile_checksum: Option<&'a YamlValue>,
    pkg_ext_checksum: Option<&'a YamlValue>,
    overrides: Option<&'a YamlValue>,
    patched_deps: Option<&'a BTreeMap<String, YamlValue>>,
    packages: Option<&'a BTreeMap<String, YamlValue>>,
    snapshots: Option<&'a BTreeMap<String, YamlValue>>,
    importers: &'a BTreeMap<String, ParsedImporter>,
}

enum WorkItem {
    Importer { id: String, is_root: bool },
    Package { node_key: String },
}

struct ResolvedPkg<'a> {
    package_key: String,
    package_val: &'a YamlValue,
    snapshot_val: Option<&'a YamlValue>,
    patch_val: Option<(&'a str, &'a YamlValue)>,
    edges: Vec<(String, String)>,
}

type ImporterEdgeList<'a> = Vec<(u8, &'a str, &'a str, Option<&'a str>)>;

impl<'a> PnpmContext<'a> {
    fn compute_importer_digest(
        &self,
        root_importer: &str,
        encoder: &mut CanonicalEncoder,
    ) -> std::result::Result<dvalin_core::BlobId, LockfileError> {
        let mut queue = VecDeque::new();
        let mut visited_importers: BTreeMap<String, ImporterEdgeList<'a>> = BTreeMap::new();
        let mut visited_packages: BTreeMap<String, ResolvedPkg<'a>> = BTreeMap::new();
        let mut external_links: BTreeSet<String> = BTreeSet::new();

        queue.push_back(WorkItem::Importer {
            id: root_importer.to_owned(),
            is_root: true,
        });

        while let Some(item) = queue.pop_front() {
            match item {
                WorkItem::Importer { id, is_root } => {
                    if visited_importers.contains_key(&id) {
                        continue;
                    }
                    let importer =
                        self.importers
                            .get(&id)
                            .ok_or_else(|| LockfileError::MissingImporter {
                                kind: LockfileKind::Pnpm,
                                importer: id.clone(),
                            })?;

                    let mut recorded_edges = Vec::new();
                    let mut sections: Vec<(u8, &BTreeMap<String, ImporterDep>)> = vec![
                        (0x01, &importer.dependencies),
                        (0x02, &importer.optional_dependencies),
                    ];
                    if is_root {
                        sections.push((0x03, &importer.dev_dependencies));
                    }

                    for (section_tag, deps) in sections {
                        for (dep_name, dep) in deps {
                            recorded_edges.push((
                                section_tag,
                                dep_name.as_str(),
                                dep.version.as_str(),
                                dep.specifier.as_deref(),
                            ));
                            self.enqueue_ref(
                                &id,
                                dep_name,
                                &dep.version,
                                &mut queue,
                                &visited_importers,
                                &visited_packages,
                                &mut external_links,
                            )?;
                        }
                    }

                    visited_importers.insert(id, recorded_edges);
                }
                WorkItem::Package { node_key } => {
                    if visited_packages.contains_key(&node_key) {
                        continue;
                    }
                    let resolved = self.resolve_package_node(&node_key)?;
                    for (dep_name, dep_ver) in &resolved.edges {
                        self.enqueue_ref(
                            ".",
                            dep_name,
                            dep_ver,
                            &mut queue,
                            &visited_importers,
                            &visited_packages,
                            &mut external_links,
                        )?;
                    }
                    visited_packages.insert(node_key, resolved);
                }
            }
        }

        self.encode_importer_closure(
            &visited_importers,
            &visited_packages,
            &external_links,
            encoder,
        );

        Ok(compute_importer_digest(
            LockfileKind::Pnpm,
            root_importer,
            encoder.as_bytes(),
        ))
    }

    fn encode_importer_closure(
        &self,
        visited_importers: &BTreeMap<String, ImporterEdgeList<'a>>,
        visited_packages: &BTreeMap<String, ResolvedPkg<'a>>,
        external_links: &BTreeSet<String>,
        encoder: &mut CanonicalEncoder,
    ) {
        encoder.clear();
        encoder.push_tag(match self.major {
            PnpmMajor::V6 => 6,
            PnpmMajor::V9 => 9,
        });
        encoder.push_str(&self.raw_version);
        push_opt_yaml(encoder, self.settings);
        push_opt_yaml(encoder, self.pnpmfile_checksum);
        push_opt_yaml(encoder, self.pkg_ext_checksum);
        push_opt_yaml(encoder, self.overrides);

        encoder.push_usize(visited_importers.len());
        for (imp_id, edges) in visited_importers {
            encoder.push_str(imp_id);
            encoder.push_usize(edges.len());
            for (section_tag, dep_name, dep_ver, spec) in edges {
                encoder.push_tag(*section_tag);
                encoder.push_str(dep_name);
                encoder.push_str(dep_ver);
                encoder.push_opt_str(*spec);
            }
        }

        encoder.push_usize(visited_packages.len());
        for (node_key, pkg) in visited_packages {
            encoder.push_str(node_key);
            encoder.push_str(&pkg.package_key);
            encoder.push_yaml_value(pkg.package_val);
            match pkg.snapshot_val {
                None => encoder.push_tag(0x00),
                Some(snap) => {
                    encoder.push_tag(0x01);
                    encoder.push_yaml_value(snap);
                }
            }
            match pkg.patch_val {
                None => encoder.push_tag(0x00),
                Some((patch_key, patch_val)) => {
                    encoder.push_tag(0x01);
                    encoder.push_str(patch_key);
                    encoder.push_yaml_value(patch_val);
                }
            }
        }

        encoder.push_usize(external_links.len());
        for link_path in external_links {
            encoder.push_str(link_path);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_ref(
        &self,
        from_importer: &str,
        dep_name: &str,
        dep_ver: &str,
        queue: &mut VecDeque<WorkItem>,
        visited_importers: &BTreeMap<String, ImporterEdgeList<'a>>,
        visited_packages: &BTreeMap<String, ResolvedPkg<'a>>,
        external_links: &mut BTreeSet<String>,
    ) -> std::result::Result<(), LockfileError> {
        if let Some(rel) = dep_ver.strip_prefix("link:") {
            let target = resolve_link_target(from_importer, rel)?;
            if self.importers.contains_key(&target) {
                if !visited_importers.contains_key(&target) {
                    queue.push_back(WorkItem::Importer {
                        id: target,
                        is_root: false,
                    });
                }
            } else {
                external_links.insert(target);
            }
            return Ok(());
        }

        let node_key = self.find_node_key(dep_name, dep_ver)?;
        if !visited_packages.contains_key(&node_key) {
            queue.push_back(WorkItem::Package { node_key });
        }
        Ok(())
    }

    fn find_node_key(&self, dep_name: &str, dep_ver: &str) -> Result<String, LockfileError> {
        let mut candidates = Vec::with_capacity(5);
        candidates.push(dep_ver.to_owned());
        candidates.push(format!("{dep_name}@{dep_ver}"));
        candidates.push(format!("/{dep_name}@{dep_ver}"));
        if let Some(stripped) = dep_ver.strip_prefix('/') {
            candidates.push(stripped.to_owned());
        } else {
            candidates.push(format!("/{dep_ver}"));
        }

        let table = match self.major {
            PnpmMajor::V6 => self.packages,
            PnpmMajor::V9 => self.snapshots,
        };
        let Some(map) = table else {
            return Err(parse_err(format!(
                "unresolved dependency `{dep_name}@{dep_ver}`: lockfile section is missing"
            )));
        };

        for candidate in candidates {
            if map.contains_key(&candidate) {
                return Ok(candidate);
            }
        }

        Err(parse_err(format!(
            "unresolved dependency `{dep_name}` (`{dep_ver}`)"
        )))
    }

    fn resolve_package_node(&self, node_key: &str) -> Result<ResolvedPkg<'a>, LockfileError> {
        match self.major {
            PnpmMajor::V6 => {
                let packages = self
                    .packages
                    .ok_or_else(|| parse_err("missing `packages` section in v6 pnpm lockfile"))?;
                let package_val = packages
                    .get(node_key)
                    .ok_or_else(|| parse_err(format!("missing v6 package entry `{node_key}`")))?;
                let package_map = package_val.as_map().ok_or_else(|| {
                    parse_err(format!("package `{node_key}` must be a YAML mapping"))
                })?;
                let edges = extract_pkg_edges(package_map, node_key)?;
                let patch_val = self.lookup_patch(node_key);
                Ok(ResolvedPkg {
                    package_key: node_key.to_owned(),
                    package_val,
                    snapshot_val: None,
                    patch_val,
                    edges,
                })
            }
            PnpmMajor::V9 => {
                let snapshots = self
                    .snapshots
                    .ok_or_else(|| parse_err("missing `snapshots` section in v9 pnpm lockfile"))?;
                let packages = self
                    .packages
                    .ok_or_else(|| parse_err("missing `packages` section in v9 pnpm lockfile"))?;
                let snapshot_val = snapshots
                    .get(node_key)
                    .ok_or_else(|| parse_err(format!("missing v9 snapshot entry `{node_key}`")))?;
                let snapshot_map = snapshot_val.as_map().ok_or_else(|| {
                    parse_err(format!("snapshot `{node_key}` must be a YAML mapping"))
                })?;
                let (package_key, package_val) = lookup_package_for_snapshot(packages, node_key)?;
                let edges = extract_pkg_edges(snapshot_map, node_key)?;
                let patch_val = self
                    .lookup_patch(node_key)
                    .or_else(|| self.lookup_patch(&package_key));

                Ok(ResolvedPkg {
                    package_key,
                    package_val,
                    snapshot_val: Some(snapshot_val),
                    patch_val,
                    edges,
                })
            }
        }
    }

    fn lookup_patch(&self, key: &str) -> Option<(&'a str, &'a YamlValue)> {
        let patched = self.patched_deps?;
        for candidate in candidate_package_keys(key) {
            if let Some((k, v)) = patched.get_key_value(&candidate) {
                return Some((k.as_str(), v));
            }
        }
        let base = strip_all_peer_suffixes(key.strip_prefix('/').unwrap_or(key));
        if let Some(pkg_name) = extract_pkg_name_from_base(base)
            && let Some((k, v)) = patched.get_key_value(pkg_name)
        {
            return Some((k.as_str(), v));
        }
        None
    }
}

fn parse_err(reason: impl Into<String>) -> LockfileError {
    LockfileError::Parse {
        kind: LockfileKind::Pnpm,
        reason: reason.into(),
    }
}

fn parse_pnpm_version(
    root: &BTreeMap<String, YamlValue>,
) -> Result<(PnpmMajor, String), LockfileError> {
    let Some(ver_val) = root.get("lockfileVersion") else {
        return Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Pnpm,
            version: "<missing>".to_owned(),
        });
    };
    let raw = match ver_val {
        YamlValue::Int(n) => n.to_string(),
        YamlValue::String(s) => s.trim().to_owned(),
        other => {
            return Err(LockfileError::UnsupportedVersion {
                kind: LockfileKind::Pnpm,
                version: format!("{other:?}"),
            });
        }
    };
    if is_major_version(&raw, "6") {
        Ok((PnpmMajor::V6, raw))
    } else if is_major_version(&raw, "9") {
        Ok((PnpmMajor::V9, raw))
    } else {
        Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Pnpm,
            version: raw,
        })
    }
}

fn is_major_version(raw: &str, major: &str) -> bool {
    if raw == major {
        return true;
    }
    let Some(rest) = raw.strip_prefix(major).and_then(|s| s.strip_prefix('.')) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn optional_map_section<'a>(
    root: &'a BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<Option<&'a BTreeMap<String, YamlValue>>, LockfileError> {
    match root.get(key) {
        None | Some(YamlValue::Null) => Ok(None),
        Some(YamlValue::Map(map)) => Ok(Some(map)),
        Some(_) => Err(parse_err(format!(
            "top-level `{key}` must be a YAML mapping"
        ))),
    }
}

fn parse_importers(
    root: &BTreeMap<String, YamlValue>,
) -> Result<BTreeMap<String, ParsedImporter>, LockfileError> {
    match root.get("importers") {
        Some(YamlValue::Map(raw_importers)) => {
            let mut out = BTreeMap::new();
            for (raw_path, val) in raw_importers {
                let norm = normalize_importer_path(LockfileKind::Pnpm, raw_path)?;
                let parsed = match val {
                    YamlValue::Null => ParsedImporter::default(),
                    YamlValue::Map(m) => parse_single_importer(m, &norm)?,
                    _ => {
                        return Err(parse_err(format!(
                            "importer `{raw_path}` must be a YAML mapping"
                        )));
                    }
                };
                if out.insert(norm.clone(), parsed).is_some() {
                    return Err(parse_err(format!(
                        "duplicate normalized importer `{norm}` in `importers`"
                    )));
                }
            }
            Ok(out)
        }
        None | Some(YamlValue::Null) => {
            let parsed = parse_single_importer(root, ".")?;
            let mut out = BTreeMap::new();
            out.insert(".".to_owned(), parsed);
            Ok(out)
        }
        Some(_) => Err(parse_err("`importers` must be a YAML mapping")),
    }
}

fn parse_single_importer(
    map: &BTreeMap<String, YamlValue>,
    importer_label: &str,
) -> Result<ParsedImporter, LockfileError> {
    Ok(ParsedImporter {
        dependencies: parse_importer_dep_section(map, "dependencies", importer_label)?,
        dev_dependencies: parse_importer_dep_section(map, "devDependencies", importer_label)?,
        optional_dependencies: parse_importer_dep_section(
            map,
            "optionalDependencies",
            importer_label,
        )?,
    })
}

fn parse_importer_dep_section(
    map: &BTreeMap<String, YamlValue>,
    section: &str,
    importer_label: &str,
) -> Result<BTreeMap<String, ImporterDep>, LockfileError> {
    let Some(raw) = map.get(section) else {
        return Ok(BTreeMap::new());
    };
    let deps_map = match raw {
        YamlValue::Null => return Ok(BTreeMap::new()),
        YamlValue::Map(m) => m,
        _ => {
            return Err(parse_err(format!(
                "`{section}` under importer `{importer_label}` must be a YAML mapping"
            )));
        }
    };

    let mut out = BTreeMap::new();
    for (dep_name, dep_val) in deps_map {
        let parsed = match dep_val {
            YamlValue::Map(m) => {
                let version = m
                    .get("version")
                    .and_then(yaml_scalar_to_string)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        parse_err(format!(
                            "dependency `{dep_name}` under importer `{importer_label}` is missing `version`"
                        ))
                    })?;
                let specifier = m.get("specifier").and_then(yaml_scalar_to_string);
                ImporterDep { specifier, version }
            }
            other => {
                let version = yaml_scalar_to_string(other)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        parse_err(format!(
                            "dependency `{dep_name}` under importer `{importer_label}` has invalid value"
                        ))
                    })?;
                ImporterDep {
                    specifier: None,
                    version,
                }
            }
        };
        out.insert(dep_name.clone(), parsed);
    }
    Ok(out)
}

fn extract_pkg_edges(
    map: &BTreeMap<String, YamlValue>,
    pkg_key: &str,
) -> Result<Vec<(String, String)>, LockfileError> {
    let mut edges = Vec::new();
    for section in ["dependencies", "optionalDependencies"] {
        let Some(raw) = map.get(section) else {
            continue;
        };
        let dep_map = match raw {
            YamlValue::Null => continue,
            YamlValue::Map(m) => m,
            _ => {
                return Err(parse_err(format!(
                    "`{section}` under `{pkg_key}` must be a YAML mapping"
                )));
            }
        };
        for (dep_name, dep_val) in dep_map {
            let dep_ver = match dep_val {
                YamlValue::Map(m) => m.get("version").and_then(yaml_scalar_to_string),
                other => yaml_scalar_to_string(other),
            }
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                parse_err(format!(
                    "dependency `{dep_name}` under `{pkg_key}` has missing or invalid version"
                ))
            })?;
            edges.push((dep_name.clone(), dep_ver));
        }
    }
    Ok(edges)
}

fn yaml_scalar_to_string(val: &YamlValue) -> Option<String> {
    match val {
        YamlValue::String(s) => Some(s.clone()),
        YamlValue::Int(i) => Some(i.to_string()),
        _ => None,
    }
}

fn resolve_link_target(from_importer: &str, rel: &str) -> Result<String, LockfileError> {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(parse_err(format!(
            "invalid `link:` target `{rel}` from importer `{from_importer}`"
        )));
    }

    let mut segments: Vec<&str> = if from_importer == "." {
        Vec::new()
    } else {
        from_importer.split('/').collect()
    };

    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    return Err(parse_err(format!(
                        "`link:{rel}` from importer `{from_importer}` escapes repository root"
                    )));
                }
            }
            normal => segments.push(normal),
        }
    }

    if segments.is_empty() {
        Ok(".".to_owned())
    } else {
        Ok(segments.join("/"))
    }
}

fn lookup_package_for_snapshot<'a>(
    packages: &'a BTreeMap<String, YamlValue>,
    snapshot_key: &str,
) -> Result<(String, &'a YamlValue), LockfileError> {
    for candidate in candidate_package_keys(snapshot_key) {
        if let Some(val) = packages.get(&candidate) {
            return Ok((candidate, val));
        }
    }
    Err(parse_err(format!(
        "v9 snapshot `{snapshot_key}` has no matching entry in `packages`"
    )))
}

fn candidate_package_keys(key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bare = key.strip_prefix('/').unwrap_or(key);
    let mut cur = bare;

    loop {
        out.push(cur.to_owned());
        out.push(format!("/{cur}"));
        let stripped = strip_one_trailing_paren_group(cur);
        if stripped.len() == cur.len() {
            break;
        }
        cur = stripped;
    }

    out
}

fn strip_all_peer_suffixes(mut s: &str) -> &str {
    loop {
        let next = strip_one_trailing_paren_group(s);
        if next.len() == s.len() {
            return s;
        }
        s = next;
    }
}

fn strip_one_trailing_paren_group(s: &str) -> &str {
    if !s.ends_with(')') {
        return s;
    }
    let mut depth = 0usize;
    for (idx, b) in s.bytes().enumerate().rev() {
        match b {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return if idx > 0 { &s[..idx] } else { s };
                }
            }
            _ => {}
        }
    }
    s
}

fn extract_pkg_name_from_base(base: &str) -> Option<&str> {
    if let Some(after_scope) = base.strip_prefix('@') {
        let slash_rel = after_scope.find('/')?;
        let after_slash = 1 + slash_rel;
        let at_rel = base.get(after_slash + 1..)?.find('@')?;
        Some(&base[..after_slash + 1 + at_rel])
    } else {
        let at_idx = base.find('@')?;
        (at_idx > 0).then(|| &base[..at_idx])
    }
}

fn push_opt_yaml(encoder: &mut CanonicalEncoder, val: Option<&YamlValue>) {
    match val {
        None => encoder.push_tag(0x00),
        Some(v) => {
            encoder.push_tag(0x01);
            encoder.push_yaml_value(v);
        }
    }
}
