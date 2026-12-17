//! Automated verification of the Dvalin workspace acyclic dependency DAG.
//!
//! Ensures:
//! 1. Only documented workspace crates exist and only allowed internal edges exist.
//! 2. The workspace dependency graph is strictly acyclic.
//! 3. `dvalin-core` has zero transitive normal dependencies on I/O, async runtime,
//!    database, compression-sys, or networking crates.
//! 4. Pure library crates do not depend on `anyhow`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

use cargo_metadata::{DependencyKind, Metadata, MetadataCommand, PackageId};

type BoxError = Box<dyn std::error::Error>;

/// Allowed direct workspace dependencies for each workspace crate.
const ALLOWED_INTERNAL_DEPS: &[(&str, &[&str])] = &[
    ("dvalin-core", &[]),
    ("dvalin-proto", &["dvalin-core"]),
    ("dvalin-cas", &["dvalin-core"]),
    ("dvalin-store", &["dvalin-core"]),
    ("dvalin-workspace", &["dvalin-core"]),
    (
        "dvalin-server",
        &[
            "dvalin-core",
            "dvalin-proto",
            "dvalin-cas",
            "dvalin-store",
            "dvalin-git-bridge",
        ],
    ),
    (
        "dvalin-cli",
        &[
            "dvalin-core",
            "dvalin-proto",
            "dvalin-cas",
            "dvalin-workspace",
        ],
    ),
    (
        "dvalin-forge",
        &[
            "dvalin-core",
            "dvalin-proto",
            "dvalin-cas",
            "dvalin-store",
            "dvalin-workspace",
        ],
    ),
    (
        "dvalin-git-bridge",
        &["dvalin-core", "dvalin-cas", "dvalin-store"],
    ),
    (
        "dvalin-sim",
        &[
            "dvalin-core",
            "dvalin-proto",
            "dvalin-cas",
            "dvalin-store",
            "dvalin-workspace",
            "dvalin-server",
            "dvalin-cli",
            "dvalin-forge",
            "dvalin-git-bridge",
        ],
    ),
];

/// Pure library crates where `anyhow` is strictly prohibited.
const PURE_LIBRARY_CRATES: &[&str] = &[
    "dvalin-core",
    "dvalin-proto",
    "dvalin-cas",
    "dvalin-store",
    "dvalin-workspace",
    "dvalin-forge",
    "dvalin-git-bridge",
];

/// Crates forbidden anywhere in `dvalin-core`'s transitive normal dependency graph.
const FORBIDDEN_CORE_TRANSITIVE_DEPS: &[&str] = &[
    "tokio",
    "async-std",
    "smol",
    "mio",
    "polling",
    "async-io",
    "hyper",
    "reqwest",
    "axum",
    "tonic",
    "h2",
    "http",
    "rustls",
    "quinn",
    "socket2",
    "tower",
    "rusqlite",
    "sqlx",
    "libsqlite3-sys",
    "tempfile",
    "walkdir",
    "notify",
    "nix",
    "rustix",
    "reflink-copy",
    "zstd",
    "zstd-sys",
    "memmap2",
    "rayon-core",
];

/// Crates forbidden as direct normal dependencies of `dvalin-core`.
const FORBIDDEN_CORE_DIRECT_DEPS: &[&str] = &["libc"];

/// Normalized dependency graph snapshot extracted from `cargo metadata` or synthetic fixtures.
#[derive(Debug, Clone, Default)]
struct DependencyGraph {
    /// Workspace member names -> direct normal dependency crate names (internal + external).
    workspace_normal_deps: BTreeMap<String, BTreeSet<String>>,
    /// Package name -> transitive normal dependency crate names (across all resolved packages).
    all_normal_deps: BTreeMap<String, BTreeSet<String>>,
}

impl DependencyGraph {
    fn from_metadata(metadata: &Metadata) -> Result<Self, BoxError> {
        let resolve = metadata
            .resolve
            .as_ref()
            .ok_or("cargo metadata did not include a dependency resolve graph")?;

        let id_to_name: BTreeMap<&PackageId, &str> = metadata
            .packages
            .iter()
            .map(|pkg| (&pkg.id, pkg.name.as_str()))
            .collect();

        let workspace_ids: BTreeSet<&PackageId> = metadata.workspace_members.iter().collect();

        let mut workspace_normal_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut all_normal_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for node in &resolve.nodes {
            let pkg_name = (*id_to_name
                .get(&node.id)
                .ok_or_else(|| format!("missing package name for node {}", node.id))?)
            .to_owned();

            let mut normal_deps = BTreeSet::new();
            for dep in &node.deps {
                let has_normal_edge = dep
                    .dep_kinds
                    .iter()
                    .any(|kind_info| kind_info.kind == DependencyKind::Normal);
                if has_normal_edge {
                    let dep_name = (*id_to_name
                        .get(&dep.pkg)
                        .ok_or_else(|| format!("missing package name for dep {}", dep.pkg))?)
                    .to_owned();
                    normal_deps.insert(dep_name);
                }
            }

            if workspace_ids.contains(&node.id) {
                workspace_normal_deps.insert(pkg_name.clone(), normal_deps.clone());
            }
            all_normal_deps
                .entry(pkg_name)
                .or_default()
                .extend(normal_deps);
        }

        Ok(Self {
            workspace_normal_deps,
            all_normal_deps,
        })
    }

    fn transitive_normal_deps(&self, root: &str) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(root.to_owned());

        while let Some(current) = queue.pop_front() {
            if let Some(deps) = self.all_normal_deps.get(&current) {
                for dep in deps {
                    if visited.insert(dep.clone()) {
                        queue.push_back(dep.clone());
                    }
                }
            }
        }

        visited
    }
}

fn check_internal_edges_and_cycles(
    graph: &DependencyGraph,
    allowed_map: &BTreeMap<&str, BTreeSet<&str>>,
    workspace_names: &BTreeSet<&str>,
    violations: &mut Vec<String>,
) {
    let mut internal_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (member, deps) in &graph.workspace_normal_deps {
        let allowed_for_member = allowed_map.get(member.as_str());
        let mut internal_edges = Vec::new();

        for dep in deps {
            if workspace_names.contains(dep.as_str()) {
                internal_edges.push(dep.as_str());
                if let Some(allowed) = allowed_for_member
                    && !allowed.contains(dep.as_str())
                {
                    violations.push(format!(
                        "forbidden workspace dependency edge: `{member}` -> `{dep}`"
                    ));
                }
            }
        }

        internal_adj.insert(member.as_str(), internal_edges);
    }

    let mut indegree: BTreeMap<&str, usize> =
        workspace_names.iter().map(|&name| (name, 0)).collect();
    for targets in internal_adj.values() {
        for &target in targets {
            if let Some(count) = indegree.get_mut(target) {
                *count += 1;
            }
        }
    }

    let mut ready: VecDeque<&str> = indegree
        .iter()
        .filter_map(|(&node, &deg)| if deg == 0 { Some(node) } else { None })
        .collect();
    let mut visited_count = 0usize;

    while let Some(node) = ready.pop_front() {
        visited_count += 1;
        if let Some(targets) = internal_adj.get(node) {
            for &target in targets {
                if let Some(count) = indegree.get_mut(target) {
                    *count -= 1;
                    if *count == 0 {
                        ready.push_back(target);
                    }
                }
            }
        }
    }

    if visited_count != workspace_names.len() {
        violations.push("workspace internal dependency graph contains a cycle".to_owned());
    }
}

fn check_core_purity_and_error_crates(graph: &DependencyGraph, violations: &mut Vec<String>) {
    if let Some(core_direct) = graph.workspace_normal_deps.get("dvalin-core") {
        for forbidden in FORBIDDEN_CORE_DIRECT_DEPS {
            if core_direct.contains(*forbidden) {
                violations.push(format!(
                    "`dvalin-core` has forbidden direct normal dependency `{forbidden}`"
                ));
            }
        }
    }

    let core_transitive = graph.transitive_normal_deps("dvalin-core");
    for forbidden in FORBIDDEN_CORE_TRANSITIVE_DEPS {
        if core_transitive.contains(*forbidden) {
            violations.push(format!(
                "`dvalin-core` has forbidden normal dependency `{forbidden}`"
            ));
        }
    }

    for lib_crate in PURE_LIBRARY_CRATES {
        if let Some(deps) = graph.workspace_normal_deps.get(*lib_crate)
            && deps.contains("anyhow")
        {
            violations.push(format!(
                "pure library crate `{lib_crate}` must not depend on `anyhow` (use `thiserror`)"
            ));
        }
    }
}

fn validate_workspace_boundaries(graph: &DependencyGraph) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    let allowed_map: BTreeMap<&str, BTreeSet<&str>> = ALLOWED_INTERNAL_DEPS
        .iter()
        .map(|(name, deps)| (*name, deps.iter().copied().collect()))
        .collect();

    let workspace_names: BTreeSet<&str> = graph
        .workspace_normal_deps
        .keys()
        .map(String::as_str)
        .collect();

    for member in &workspace_names {
        if !allowed_map.contains_key(member) {
            violations.push(format!(
                "undocumented workspace member crate `{member}`; update architecture contract first"
            ));
        }
    }

    for expected in allowed_map.keys() {
        if !workspace_names.contains(expected) {
            violations.push(format!(
                "expected workspace member crate `{expected}` is missing"
            ));
        }
    }

    check_internal_edges_and_cycles(graph, &allowed_map, &workspace_names, &mut violations);
    check_core_purity_and_error_crates(graph, &mut violations);

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn baseline_valid_graph() -> DependencyGraph {
    let mut workspace_normal_deps = BTreeMap::new();
    let mut all_normal_deps = BTreeMap::new();

    for &(crate_name, allowed_internal) in ALLOWED_INTERNAL_DEPS {
        let deps: BTreeSet<String> = allowed_internal
            .iter()
            .map(|&name| name.to_owned())
            .collect();
        workspace_normal_deps.insert(crate_name.to_owned(), deps.clone());
        all_normal_deps.insert(crate_name.to_owned(), deps);
    }

    DependencyGraph {
        workspace_normal_deps,
        all_normal_deps,
    }
}

#[test]
fn workspace_matches_architecture_dag() -> Result<(), BoxError> {
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("Cargo.toml");
    let metadata = MetadataCommand::new().manifest_path(manifest_path).exec()?;
    let graph = DependencyGraph::from_metadata(&metadata)?;

    if let Err(violations) = validate_workspace_boundaries(&graph) {
        return Err(format!(
            "architecture DAG boundary violations:\n- {}",
            violations.join("\n- ")
        )
        .into());
    }

    Ok(())
}

#[test]
fn rejects_forbidden_cross_lane_dependency() -> Result<(), BoxError> {
    let mut graph = baseline_valid_graph();
    graph
        .workspace_normal_deps
        .get_mut("dvalin-cas")
        .ok_or("missing dvalin-cas")?
        .insert("dvalin-store".to_owned());

    let err = validate_workspace_boundaries(&graph)
        .err()
        .ok_or("expected boundary error for dvalin-cas -> dvalin-store")?;
    assert!(
        err.iter()
            .any(|msg| msg.contains("`dvalin-cas` -> `dvalin-store`")),
        "unexpected violations: {err:?}"
    );
    Ok(())
}

#[test]
fn rejects_server_dependency_from_leaf_crate() -> Result<(), BoxError> {
    let mut graph = baseline_valid_graph();
    graph
        .workspace_normal_deps
        .get_mut("dvalin-workspace")
        .ok_or("missing dvalin-workspace")?
        .insert("dvalin-server".to_owned());

    let err = validate_workspace_boundaries(&graph)
        .err()
        .ok_or("expected boundary error for dvalin-workspace -> dvalin-server")?;
    assert!(
        err.iter()
            .any(|msg| msg.contains("`dvalin-workspace` -> `dvalin-server`")),
        "unexpected violations: {err:?}"
    );
    Ok(())
}

#[test]
fn rejects_runtime_or_io_crate_in_dvalin_core() -> Result<(), BoxError> {
    let mut tokio_graph = baseline_valid_graph();
    tokio_graph
        .all_normal_deps
        .get_mut("dvalin-core")
        .ok_or("missing dvalin-core")?
        .insert("tokio".to_owned());

    let err = validate_workspace_boundaries(&tokio_graph)
        .err()
        .ok_or("expected boundary error for dvalin-core -> tokio")?;
    assert!(
        err.iter()
            .any(|msg| msg.contains("`dvalin-core` has forbidden normal dependency `tokio`")),
        "unexpected violations: {err:?}"
    );

    let mut sqlite_graph = baseline_valid_graph();
    sqlite_graph
        .all_normal_deps
        .entry("transitive-helper".to_owned())
        .or_default()
        .insert("rusqlite".to_owned());
    sqlite_graph
        .all_normal_deps
        .get_mut("dvalin-core")
        .ok_or("missing dvalin-core")?
        .insert("transitive-helper".to_owned());

    let err = validate_workspace_boundaries(&sqlite_graph)
        .err()
        .ok_or("expected boundary error for dvalin-core transitive rusqlite")?;
    assert!(
        err.iter()
            .any(|msg| msg.contains("`dvalin-core` has forbidden normal dependency `rusqlite`")),
        "unexpected violations: {err:?}"
    );
    Ok(())
}

#[test]
fn rejects_direct_libc_in_dvalin_core() -> Result<(), BoxError> {
    let mut graph = baseline_valid_graph();
    graph
        .workspace_normal_deps
        .get_mut("dvalin-core")
        .ok_or("missing dvalin-core")?
        .insert("libc".to_owned());

    let err = validate_workspace_boundaries(&graph)
        .err()
        .ok_or("expected boundary error for direct dvalin-core -> libc")?;
    assert!(
        err.iter()
            .any(|msg| msg.contains("`dvalin-core` has forbidden direct normal dependency `libc`")),
        "unexpected violations: {err:?}"
    );
    Ok(())
}

#[test]
fn rejects_anyhow_in_library_crate() -> Result<(), BoxError> {
    let mut graph = baseline_valid_graph();
    graph
        .workspace_normal_deps
        .get_mut("dvalin-cas")
        .ok_or("missing dvalin-cas")?
        .insert("anyhow".to_owned());

    let err = validate_workspace_boundaries(&graph)
        .err()
        .ok_or("expected boundary error for dvalin-cas -> anyhow")?;
    assert!(
        err.iter()
            .any(|msg| msg.contains("`dvalin-cas` must not depend on `anyhow`")),
        "unexpected violations: {err:?}"
    );
    Ok(())
}

#[test]
fn rejects_dependency_cycle() -> Result<(), BoxError> {
    let mut graph = baseline_valid_graph();
    graph
        .workspace_normal_deps
        .get_mut("dvalin-cas")
        .ok_or("missing dvalin-cas")?
        .insert("dvalin-store".to_owned());
    graph
        .workspace_normal_deps
        .get_mut("dvalin-store")
        .ok_or("missing dvalin-store")?
        .insert("dvalin-cas".to_owned());

    let err = validate_workspace_boundaries(&graph)
        .err()
        .ok_or("expected cycle error")?;
    assert!(
        err.iter().any(|msg| msg.contains("contains a cycle")),
        "unexpected violations: {err:?}"
    );
    Ok(())
}
