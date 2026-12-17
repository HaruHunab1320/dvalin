//! Unit, property-based (`proptest`), and scale/latency tests for `dvalin-forge`
//! target graph parsing (`dvalin.toml`) and Merkle-pruned `AffectedPruner`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::str::FromStr;

use dvalin_core::{
    BlobId, CanonicalPath, FileMode, LeafEntry, LeafKind, MerkleTreeSnapshot, Tree, TreeId,
    build_merkle_tree, diff_trees,
};
use dvalin_forge::ForgeError;
use dvalin_forge::graph::{
    ForgeConfig, ForgeMetadata, TargetConfig, TargetGraph, TargetTier, normalize_repo_path,
};
use dvalin_forge::prune::{AffectedPruner, compute_target_digest, hash_to_blob_id};
use proptest::prelude::*;
use tempfile::tempdir;

type BoxError = Box<dyn std::error::Error>;

fn make_leaf(path: &str, bytes: &[u8], mode: FileMode) -> Result<LeafEntry, BoxError> {
    let kind = match mode {
        FileMode::Regular | FileMode::Executable => LeafKind::Blob {
            id: BlobId::hash_bytes(bytes),
            size: u64::try_from(bytes.len())?,
        },
        FileMode::Symlink => LeafKind::Symlink {
            target: BlobId::hash_bytes(bytes),
        },
        FileMode::Directory => return Err("directory mode is not a leaf".into()),
    };
    Ok(LeafEntry::new(CanonicalPath::parse(path)?, mode, kind)?)
}

fn trimmed_stores(
    base: &MerkleTreeSnapshot,
    head: &MerkleTreeSnapshot,
) -> (BTreeMap<TreeId, Tree>, BTreeMap<TreeId, Tree>) {
    let mut base_trees = base.trees.clone();
    let mut head_trees = head.trees.clone();
    let shared_ids: Vec<TreeId> = base_trees
        .keys()
        .filter(|id| head_trees.contains_key(*id))
        .copied()
        .collect();
    for id in shared_ids {
        base_trees.remove(&id);
        head_trees.remove(&id);
    }
    (base_trees, head_trees)
}

#[test]
fn parses_valid_toml_and_resolves_defaults() -> Result<(), BoxError> {
    let manifest = r#"
[forge]
toolchain_hash = "rust-1.100-blake3"
default_timeout_secs = 90
config_path = "./dvalin.toml"

[targets.fmt]
tier = "fast"
sources = ["**/*.rs", "rustfmt.toml"]
command = ["cargo", "fmt", "--check"]

[targets.core-test]
tier = "Heavy"
sources = ["crates/core/**/*.rs", "crates/core/Cargo.toml"]
deps = ["fmt", "fmt"]
command = ["cargo", "nextest", "run", "-p", "core"]
env_allowlist = ["RUST_LOG"]
outputs = ["target/core-test.junit"]
timeout_secs = 300

[targets.standalone]
sources = ["./Cargo.toml"]
toolchain_hash = "custom-tc-42"
command = ["cargo", "metadata", "--no-deps"]
"#;

    let graph = TargetGraph::from_toml_str(manifest)?;
    assert_eq!(graph.len(), 3);
    assert!(!graph.is_empty());
    assert!(graph.contains("fmt"));

    let fmt = graph.get("fmt").ok_or("missing fmt target")?;
    assert_eq!(fmt.tier, TargetTier::Fast);
    assert_eq!(fmt.toolchain_hash, "rust-1.100-blake3");
    assert_eq!(fmt.timeout_secs, Some(90));
    assert_eq!(fmt.deps, Vec::<String>::new());

    let core_test = graph.get("core-test").ok_or("missing core-test target")?;
    assert_eq!(core_test.tier, TargetTier::Heavy);
    assert_eq!(core_test.deps, vec!["fmt".to_owned()]);
    assert_eq!(core_test.timeout_secs, Some(300));
    assert_eq!(core_test.env_allowlist, vec!["RUST_LOG".to_owned()]);
    assert_eq!(core_test.outputs, vec!["target/core-test.junit".to_owned()]);

    let standalone = graph.get("standalone").ok_or("missing standalone target")?;
    assert_eq!(standalone.tier, TargetTier::Fast);
    assert_eq!(standalone.toolchain_hash, "custom-tc-42");
    assert_eq!(standalone.sources, vec!["Cargo.toml".to_owned()]);

    // Dependencies-first with lexicographical tie-breaking: `fmt` and `standalone` are ready
    // initially (`fmt` < `standalone`); once `fmt` finishes, `core-test` < `standalone`.
    assert_eq!(graph.topo_names(), vec!["fmt", "core-test", "standalone"]);
    assert_eq!(
        graph.dependents_of("fmt"),
        Some(&["core-test".to_owned()][..])
    );
    assert_eq!(
        graph.dependencies_of("core-test"),
        Some(&["fmt".to_owned()][..])
    );
    assert_eq!(
        graph.targets_for_tier(TargetTier::Fast).len(),
        2,
        "fmt and standalone are Fast"
    );
    assert_eq!(graph.targets_for_tier(TargetTier::Heavy).len(), 1);
    Ok(())
}

#[test]
fn parses_array_of_tables_targets_and_default_toolchain_fallback() -> Result<(), BoxError> {
    let manifest = r#"
[[targets]]
name = "b_test"
deps = ["a_lint"]
command = ["echo", "test"]

[[targets]]
name = "a_lint"
sources = ["src/*.rs"]
command = ["echo", "lint"]
"#;

    let graph = TargetGraph::from_toml_str(manifest)?;
    assert_eq!(graph.topo_names(), vec!["a_lint", "b_test"]);
    let a = graph.get("a_lint").ok_or("missing a_lint")?;
    let b = graph.get("b_test").ok_or("missing b_test")?;
    assert_eq!(a.toolchain_hash, b.toolchain_hash);
    assert_eq!(a.toolchain_hash.len(), 64);
    Ok(())
}

#[test]
fn rejects_invalid_manifests_cycles_missing_deps_and_bad_globs() -> Result<(), BoxError> {
    // 1. Invalid TOML syntax
    let bad_toml = TargetGraph::from_toml_str("[targets.broken\ncommand = [");
    assert!(matches!(bad_toml, Err(ForgeError::TomlParse(_))));

    // 2. Empty command
    let empty_cmd = r"
[targets.lint]
command = []
";
    assert!(matches!(
        TargetGraph::from_toml_str(empty_cmd),
        Err(ForgeError::InvalidTarget { .. })
    ));

    // 3. Invalid target name
    let bad_name = r#"
[targets."bad/name"]
command = ["true"]
"#;
    assert!(matches!(
        TargetGraph::from_toml_str(bad_name),
        Err(ForgeError::InvalidTargetName { .. })
    ));

    // 4. Missing dependency
    let missing_dep = r#"
[targets.app]
deps = ["nonexistent"]
command = ["cargo", "test"]
"#;
    assert!(matches!(
        TargetGraph::from_toml_str(missing_dep),
        Err(ForgeError::MissingDependency { ref target, ref dependency })
            if target == "app" && dependency == "nonexistent"
    ));

    // 5. Invalid glob syntax
    let bad_glob = r#"
[targets.app]
sources = ["crates/[unclosed"]
command = ["cargo", "test"]
"#;
    assert!(matches!(
        TargetGraph::from_toml_str(bad_glob),
        Err(ForgeError::InvalidGlob { ref target, .. }) if target == "app"
    ));

    // 6. Self-cycle
    let self_cycle = r#"
[targets.solo]
deps = ["solo"]
command = ["true"]
"#;
    let err = TargetGraph::from_toml_str(self_cycle)
        .err()
        .ok_or("expected self-cycle error")?;
    assert!(matches!(
        err,
        ForgeError::DependencyCycle { ref cycle } if cycle == &vec!["solo".to_owned(), "solo".to_owned()]
    ));

    // 7. Multi-node cycle with non-cycle prefix (`entry -> alpha -> beta -> gamma -> alpha`)
    let chain_cycle = r#"
[targets.entry]
deps = ["alpha"]
command = ["true"]

[targets.alpha]
deps = ["beta"]
command = ["true"]

[targets.beta]
deps = ["gamma"]
command = ["true"]

[targets.gamma]
deps = ["alpha"]
command = ["true"]
"#;
    let err = TargetGraph::from_toml_str(chain_cycle)
        .err()
        .ok_or("expected cycle error")?;
    match err {
        ForgeError::DependencyCycle { cycle } => {
            assert_eq!(cycle.first(), cycle.last());
            assert_eq!(cycle.len(), 4);
            assert!(
                !cycle.contains(&"entry".to_owned()),
                "non-cycle prefix should not be included in cycle chain: {cycle:?}"
            );
        }
        other => return Err(format!("expected DependencyCycle, got {other}").into()),
    }

    // 8. Path normalization failures
    assert_eq!(
        normalize_repo_path("./crates/a/lib.rs")?.as_str(),
        "crates/a/lib.rs"
    );
    for bad_path in ["", "./", "../secret", "/abs/path", "a//b", "a\\b"] {
        assert!(matches!(
            normalize_repo_path(bad_path),
            Err(ForgeError::InvalidPath { .. })
        ));
    }

    Ok(())
}

#[test]
fn glob_literal_separator_and_transitive_closure_pruning() -> Result<(), BoxError> {
    let manifest = r#"
[targets.core]
tier = "fast"
sources = ["crates/core/**/*.rs", "crates/core/*.toml"]
command = ["cargo", "test", "-p", "core"]

[targets.cas]
tier = "fast"
sources = ["crates/cas/**/*.rs"]
deps = ["core"]
command = ["cargo", "test", "-p", "cas"]

[targets.server]
tier = "heavy"
sources = ["crates/server/**/*.rs"]
deps = ["cas"]
command = ["cargo", "test", "-p", "server"]

[targets.docs]
tier = "fast"
sources = ["docs/*.md"]
command = ["mdbook", "test"]
"#;

    let graph = TargetGraph::from_toml_str(manifest)?;
    let pruner = AffectedPruner::new(&graph);

    // Direct match on `crates/core/src/lib.rs` propagates `core -> cas -> server`, pruning `docs`.
    let plan = pruner.prune_raw_paths(&["./crates/core/src/lib.rs"])?;
    assert!(!plan.config_changed);
    assert_eq!(plan.direct_targets, vec!["core".to_owned()]);
    assert_eq!(plan.affected_names(), vec!["core", "cas", "server"]);
    assert_eq!(plan.targets_for_tier(TargetTier::Fast).len(), 2);
    assert_eq!(plan.targets_for_tier(TargetTier::Heavy).len(), 1);
    assert!(!plan.contains_target("docs"));

    // `docs/*.md` matches `docs/guide.md`, NOT `docs/adr/0001.md` due to literal_separator(true).
    let nested_doc = pruner.prune_paths(&[CanonicalPath::parse("docs/adr/0001.md")?]);
    assert!(nested_doc.is_empty());

    let top_doc = pruner.prune_paths(&[CanonicalPath::parse("docs/guide.md")?]);
    assert_eq!(top_doc.affected_names(), vec!["docs"]);

    // Changing `dvalin.toml` marks all targets affected when config check is active.
    let cfg_plan = pruner.prune_paths(&[CanonicalPath::parse("dvalin.toml")?]);
    assert!(cfg_plan.config_changed);
    assert_eq!(cfg_plan.affected_target_count(), 4);

    // Disabling config path check avoids full-graph invalidation on `dvalin.toml`.
    let no_cfg_pruner = pruner.clone().with_config_path(None);
    let no_cfg_plan = no_cfg_pruner.prune_paths(&[CanonicalPath::parse("dvalin.toml")?]);
    assert!(!no_cfg_plan.config_changed);
    assert!(no_cfg_plan.is_empty());

    Ok(())
}

#[test]
fn merkle_pruner_skips_identical_subtrees_without_lookup() -> Result<(), BoxError> {
    let manifest = r#"
[targets.alpha]
sources = ["alpha/**/*.rs"]
command = ["cargo", "test", "-p", "alpha"]

[targets.beta]
sources = ["beta/**/*.rs"]
deps = ["alpha"]
command = ["cargo", "test", "-p", "beta"]

[targets.gamma]
sources = ["gamma/**/*.rs"]
command = ["cargo", "test", "-p", "gamma"]
"#;

    let graph = TargetGraph::from_toml_str(manifest)?;
    let pruner = AffectedPruner::new(&graph);

    let base_snap = build_merkle_tree([
        make_leaf("alpha/src/lib.rs", b"alpha-v1", FileMode::Regular)?,
        make_leaf("beta/src/lib.rs", b"beta-v1", FileMode::Regular)?,
        make_leaf("gamma/src/lib.rs", b"gamma-v1", FileMode::Regular)?,
        make_leaf("gamma/src/helper.rs", b"helper-v1", FileMode::Regular)?,
    ])?;

    let head_snap = build_merkle_tree([
        make_leaf("alpha/src/lib.rs", b"alpha-v2", FileMode::Regular)?,
        make_leaf("beta/src/lib.rs", b"beta-v1", FileMode::Regular)?,
        make_leaf("gamma/src/lib.rs", b"gamma-v1", FileMode::Regular)?,
        make_leaf("gamma/src/helper.rs", b"helper-v1", FileMode::Regular)?,
    ])?;

    // Remove ALL unchanged subtrees (`beta`, `gamma`, `beta/src`, `gamma/src`) from both stores.
    let (trimmed_base, trimmed_head) = trimmed_stores(&base_snap, &head_snap);
    let plan = pruner.prune_trees(
        Some(&base_snap.root),
        &head_snap.root,
        &trimmed_base,
        &trimmed_head,
    )?;

    assert_eq!(plan.direct_targets, vec!["alpha".to_owned()]);
    assert_eq!(plan.affected_names(), vec!["alpha", "beta"]);
    assert_eq!(plan.subtrees_skipped, 2, "beta and gamma subtrees skipped");
    assert_eq!(
        plan.changed_paths,
        vec![CanonicalPath::parse("alpha/src/lib.rs")?]
    );

    // Identical root short-circuits even against an empty TreeLookup store.
    let empty_store: BTreeMap<TreeId, Tree> = BTreeMap::new();
    let noop = pruner.prune_tree(Some(base_snap.root), base_snap.root, &empty_store)?;
    assert!(noop.is_empty());
    assert_eq!(noop.subtrees_skipped, 1);

    // `None` base compares against empty tree cleanly.
    let initial = pruner.prune_snapshots(None, &head_snap)?;
    assert_eq!(initial.affected_names(), vec!["alpha", "beta", "gamma"]);
    assert_eq!(initial.subtrees_skipped, 0);

    Ok(())
}

#[test]
fn target_input_digest_captures_matched_leaves_and_deps_deterministically() -> Result<(), BoxError>
{
    let manifest = r#"
[forge]
toolchain_hash = "tc-v1"

[targets.base]
sources = ["base/**/*.rs"]
command = ["cargo", "build", "-p", "base"]

[targets.app]
sources = ["app/**/*.rs"]
deps = ["base"]
command = ["cargo", "build", "-p", "app"]

[targets.other]
sources = ["other/**/*.rs"]
command = ["cargo", "build", "-p", "other"]
"#;

    let graph = TargetGraph::from_toml_str(manifest)?;
    let pruner = AffectedPruner::new(&graph);

    let l_base = make_leaf("base/lib.rs", b"pub fn base() {}", FileMode::Regular)?;
    let l_app = make_leaf("app/main.rs", b"fn main() {}", FileMode::Regular)?;
    let l_other = make_leaf("other/lib.rs", b"pub fn other() {}", FileMode::Regular)?;

    let snap1 = build_merkle_tree([l_base.clone(), l_app.clone(), l_other.clone()])?;

    // Mutate `other/lib.rs`: `base` and `app` input digests must stay identical; `other` changes.
    let l_other_v2 = make_leaf("other/lib.rs", b"pub fn other_v2() {}", FileMode::Regular)?;
    let snap2 = build_merkle_tree([l_base.clone(), l_app.clone(), l_other_v2])?;

    let digests1 = pruner.all_target_input_digests(&snap1)?;
    let digests2 = pruner.all_target_input_digests(&snap2)?;
    assert_eq!(digests1.get("base"), digests2.get("base"));
    assert_eq!(digests1.get("app"), digests2.get("app"));
    assert_ne!(digests1.get("other"), digests2.get("other"));
    assert_eq!(pruner.target_input_digest("app", &snap1)?, digests1["app"]);

    // Mutate `base/lib.rs`: both `base` and transitive dependent `app` input digests change!
    let l_base_v2 = make_leaf("base/lib.rs", b"pub fn base_v2() {}", FileMode::Regular)?;
    let snap3 = build_merkle_tree([l_base_v2, l_app.clone(), l_other])?;
    let digests3 = pruner.all_target_input_digests(&snap3)?;
    assert_ne!(digests1.get("base"), digests3.get("base"));
    assert_ne!(digests1.get("app"), digests3.get("app"));
    assert_eq!(digests1.get("other"), digests3.get("other"));

    // Standalone helper produces identical digest independent of leaf ordering.
    let base_spec = graph.get("base").ok_or("missing base")?;
    let app_spec = graph.get("app").ok_or("missing app")?;
    let l_app_2 = make_leaf("app/extra.rs", b"extra", FileMode::Executable)?;
    let mut dep_map = BTreeMap::new();
    dep_map.insert("base".to_owned(), digests1["base"]);
    let d_ab = compute_target_digest(app_spec, &[l_app.clone(), l_app_2.clone()], &dep_map)?;
    let d_ba = compute_target_digest(app_spec, &[l_app_2, l_app], &dep_map)?;
    assert_eq!(d_ab, d_ba);
    assert_ne!(hash_to_blob_id(d_ab), hash_to_blob_id(digests1["base"]));
    assert_eq!(
        pruner.target_subtree_id("base", [&l_base])?,
        build_merkle_tree([l_base])?.root
    );
    assert_ne!(base_spec.name, app_spec.name);
    assert_eq!(
        pruner.target_input_digest_from_tree("app", &snap1.root, &snap1)?,
        digests1["app"]
    );
    assert_eq!(
        pruner.all_target_input_digests_from_tree(&snap1.root, &snap1)?,
        digests1
    );
    Ok(())
}

#[test]
fn exercises_glob_edge_cases_tier_parsing_file_loading_and_empty_graph() -> Result<(), BoxError> {
    assert_eq!(TargetTier::from_str("fast")?, TargetTier::Fast);
    assert_eq!(TargetTier::from_str("HEAVY")?, TargetTier::Heavy);
    assert!(TargetTier::from_str("medium").is_err());

    let empty_graph = TargetGraph::from_toml_str("")?;
    assert!(empty_graph.is_empty());
    assert_eq!(empty_graph.topo_order(), Vec::<&_>::new());
    let empty_pruner = AffectedPruner::new(&empty_graph);
    let empty_plan = empty_pruner.prune_paths(&[CanonicalPath::parse("dvalin.toml")?]);
    assert!(empty_plan.is_empty());
    assert!(empty_plan.config_changed);

    let dir = tempdir()?;
    let manifest_path = dir.path().join("dvalin.toml");
    let manifest = r#"
[targets.braces_root]
sources = ["{crates,libs}/**/*.rs"]
command = ["echo", "braces"]

[targets.braces_nested]
sources = ["packages/{pkg_a,pkg_b}/**/*.rs"]
deps = ["braces_root"]
command = ["echo", "nested"]

[targets.escaped]
sources = ["assets/icon[*].svg"]
command = ["echo", "icon"]
"#;
    std::fs::write(&manifest_path, manifest)?;

    let graph = TargetGraph::from_toml_file(&manifest_path)?;
    assert!(graph.target_matches_path("braces_root", &CanonicalPath::parse("libs/foo/lib.rs")?)?);
    assert!(graph.target_matches_path(
        "braces_nested",
        &CanonicalPath::parse("packages/pkg_b/src/main.rs")?,
    )?);
    assert!(!graph.target_matches_path(
        "braces_nested",
        &CanonicalPath::parse("packages/pkg_c/src/main.rs")?,
    )?);
    assert!(graph.target_matches_path("escaped", &CanonicalPath::parse("assets/icon*.svg")?)?);
    assert!(matches!(
        graph.target_matches_path("missing", &CanonicalPath::parse("a.rs")?),
        Err(ForgeError::UnknownTarget(_))
    ));

    let closure = graph.transitive_dependents(["braces_root"])?;
    let names: Vec<&str> = closure.iter().map(|spec| spec.name.as_str()).collect();
    assert_eq!(names, vec!["braces_root", "braces_nested"]);
    assert!(matches!(
        graph.transitive_dependents(["missing"]),
        Err(ForgeError::UnknownTarget(_))
    ));

    let pruner = AffectedPruner::new(&graph);
    let all_plan = pruner.prune_all(vec![CanonicalPath::parse("libs/foo/lib.rs")?], 3);
    assert_eq!(all_plan.direct_targets, vec!["braces_root".to_owned()]);
    assert_eq!(all_plan.affected_target_count(), 3);
    assert_eq!(all_plan.subtrees_skipped, 3);
    assert_eq!(all_plan.direct_target_count(), 1);
    Ok(())
}

#[test]
fn scale_benchmark_100_targets_10000_files_prunes_under_10ms() -> Result<(), BoxError> {
    const NUM_TARGETS: usize = 100;
    const FILES_PER_TARGET: usize = 102;

    let mut targets_map = BTreeMap::new();
    let mut base_leaves = Vec::with_capacity(NUM_TARGETS * FILES_PER_TARGET);

    for i in 0..NUM_TARGETS {
        let name = format!("pkg_{i:03}");
        let mut deps = Vec::new();
        // Create 10 independent 10-node chains so mutating `pkg_042` affects `pkg_042..pkg_049`
        // (8 targets) while leaving 92 targets pruned.
        if i % 10 > 0 {
            deps.push(format!("pkg_{:03}", i - 1));
        }

        let tier = if i % 2 == 0 {
            TargetTier::Fast
        } else {
            TargetTier::Heavy
        };
        targets_map.insert(
            name,
            TargetConfig {
                tier,
                sources: vec![
                    format!("packages/pkg_{i:03}/**/*.rs"),
                    format!("packages/pkg_{i:03}/Cargo.toml"),
                ],
                deps,
                toolchain_hash: None,
                command: vec!["cargo".to_owned(), "test".to_owned()],
                env_allowlist: Vec::new(),
                outputs: Vec::new(),
                timeout_secs: Some(60),
                lockfile: None,
                env_layers: Vec::new(),
            },
        );

        base_leaves.push(make_leaf(
            &format!("packages/pkg_{i:03}/Cargo.toml"),
            format!("[package]\nname = \"pkg_{i:03}\"").as_bytes(),
            FileMode::Regular,
        )?);
        for f in 0..(FILES_PER_TARGET - 1) {
            base_leaves.push(make_leaf(
                &format!("packages/pkg_{i:03}/src/mod_{f:03}.rs"),
                format!("pub fn f_{i}_{f}() -> usize {{ {f} }}").as_bytes(),
                FileMode::Regular,
            )?);
        }
    }

    assert_eq!(base_leaves.len(), 10_200);
    let base_snap = build_merkle_tree(base_leaves.clone())?;

    // Mutate exactly 1 file inside `pkg_042`.
    let mutated_path_str = "packages/pkg_042/src/mod_007.rs";
    let mutated_path = CanonicalPath::parse(mutated_path_str)?;
    let mut head_leaves = base_leaves;
    let target_pos = head_leaves
        .iter()
        .position(|leaf| leaf.path == mutated_path)
        .ok_or("missing target leaf")?;
    head_leaves[target_pos] = make_leaf(
        mutated_path_str,
        b"pub fn f_42_7() -> usize { 999_999 }",
        FileMode::Regular,
    )?;
    let head_snap = build_merkle_tree(head_leaves)?;

    let graph = TargetGraph::from_config(ForgeConfig {
        forge: ForgeMetadata::default(),
        env_layers: BTreeMap::new(),
        targets: targets_map,
    })?;
    let pruner = AffectedPruner::new(&graph);

    let merkle_plan = pruner.prune_snapshots(Some(&base_snap), &head_snap)?;
    let path_plan = pruner.prune_paths(std::slice::from_ref(&mutated_path));

    println!(
        "scale_benchmark_100_targets_10000_files: merkle_prune={}us (subtrees_skipped={}), path_prune={}us",
        merkle_plan.elapsed_micros, merkle_plan.subtrees_skipped, path_plan.elapsed_micros
    );

    assert_eq!(merkle_plan.direct_targets, vec!["pkg_042".to_owned()]);
    assert_eq!(
        merkle_plan.affected_names(),
        vec![
            "pkg_042", "pkg_043", "pkg_044", "pkg_045", "pkg_046", "pkg_047", "pkg_048", "pkg_049",
        ]
    );
    assert_eq!(merkle_plan.affected_names(), path_plan.affected_names());
    assert!(
        merkle_plan.subtrees_skipped >= 99,
        "expected >= 99 untouched package subtrees skipped, got {}",
        merkle_plan.subtrees_skipped
    );
    assert!(
        merkle_plan.elapsed_micros < 10_000,
        "Merkle prune exceeded 10ms budget: {} us",
        merkle_plan.elapsed_micros
    );
    assert!(
        path_plan.elapsed_micros < 10_000,
        "Path prune exceeded 10ms budget: {} us",
        path_plan.elapsed_micros
    );

    Ok(())
}

// --- Property-based tests (`proptest`) ---

fn shuffle_deterministic<T>(items: &mut [T], mut seed: u64) {
    for idx in (1..items.len()).rev() {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let bound = u64::try_from(idx + 1).unwrap_or(1);
        let swap_idx = usize::try_from(seed % bound).unwrap_or(0);
        items.swap(idx, swap_idx);
    }
}

fn random_dag_strategy()
-> impl Strategy<Value = Vec<(String, Vec<String>, Vec<String>, TargetTier)>> {
    (1usize..=16).prop_flat_map(|n| {
        let edges = prop::collection::vec(prop::collection::vec(any::<bool>(), n), n);
        let tiers = prop::collection::vec(
            prop_oneof![Just(TargetTier::Fast), Just(TargetTier::Heavy)],
            n,
        );
        let globs = prop::collection::vec(0usize..6, n);
        (Just(n), edges, tiers, globs).prop_map(|(n, edge_matrix, tiers, glob_buckets)| {
            (0..n)
                .map(|i| {
                    let name = format!("t_{i:02}");
                    // Only allow edges to strictly lower indices `j < i` so graph is strictly acyclic.
                    let deps: Vec<String> = (0..i)
                        .filter(|&j| edge_matrix[i][j])
                        .map(|j| format!("t_{j:02}"))
                        .collect();
                    let bucket = glob_buckets[i];
                    let sources = vec![format!("pkg_{bucket}/**/*.rs")];
                    (name, deps, sources, tiers[i])
                })
                .collect()
        })
    })
}

fn valid_leaf_set_strategy() -> impl Strategy<Value = Vec<LeafEntry>> {
    prop::collection::vec(
        (
            prop::collection::vec("[a-z]{1,4}", 1..=3),
            prop_oneof![Just(FileMode::Regular), Just(FileMode::Executable)],
            prop::collection::vec(any::<u8>(), 0..=32),
        ),
        0..=16,
    )
    .prop_map(|raw_items| {
        let mut chosen: BTreeMap<CanonicalPath, LeafEntry> = BTreeMap::new();
        for (segs, mode, bytes) in raw_items {
            if let Ok(path) = CanonicalPath::parse(&segs.join("/")) {
                let clashes = chosen.keys().any(|existing| {
                    existing.starts_with_prefix(&path) || path.starts_with_prefix(existing)
                });
                if !clashes {
                    let id = BlobId::hash_bytes(&bytes);
                    let size = u64::try_from(bytes.len()).unwrap_or(0);
                    if let Ok(leaf) =
                        LeafEntry::new(path.clone(), mode, LeafKind::Blob { id, size })
                    {
                        chosen.insert(path, leaf);
                    }
                }
            }
        }
        chosen.into_values().collect()
    })
}

proptest! {
    #[test]
    fn prop_topo_order_valid_and_declaration_order_independent(
        dag in random_dag_strategy(),
        seed in any::<u64>(),
    ) {
        let mut targets_a = BTreeMap::new();
        let mut ordered_for_array = Vec::with_capacity(dag.len());
        for (name, deps, sources, tier) in &dag {
            let mut rev_deps = deps.clone();
            shuffle_deterministic(&mut rev_deps, seed);
            let cfg = TargetConfig {
                tier: *tier,
                sources: sources.clone(),
                deps: deps.clone(),
                toolchain_hash: None,
                command: vec!["true".to_owned()],
                env_allowlist: Vec::new(),
                outputs: Vec::new(),
                timeout_secs: None,
                lockfile: None,
                env_layers: Vec::new(),
            };
            targets_a.insert(name.clone(), cfg);
            ordered_for_array.push((name.clone(), rev_deps, sources.clone(), *tier));
        }
        shuffle_deterministic(&mut ordered_for_array, seed.wrapping_add(99));

        let mut toml_array = String::new();
        for (name, deps, sources, tier) in &ordered_for_array {
            let _ = writeln!(toml_array, "[[targets]]");
            let _ = writeln!(toml_array, "name = \"{name}\"");
            let _ = writeln!(toml_array, "tier = \"{tier}\"");
            let _ = writeln!(toml_array, "sources = {sources:?}");
            let _ = writeln!(toml_array, "deps = {deps:?}");
            let _ = writeln!(toml_array, "command = [\"true\"]\n");
        }

        let graph_a = TargetGraph::from_config(ForgeConfig {
            forge: ForgeMetadata::default(),
            env_layers: BTreeMap::new(),
            targets: targets_a,
        })?;
        let graph_b = TargetGraph::from_toml_str(&toml_array)?;

        prop_assert_eq!(graph_a.topo_names(), graph_b.topo_names());

        let order = graph_a.topo_names();
        prop_assert_eq!(order.len(), dag.len());
        let mut pos = BTreeMap::new();
        for (idx, name) in order.iter().enumerate() {
            pos.insert(*name, idx);
        }
        for (name, deps, _, _) in &dag {
            let target_pos = pos[name.as_str()];
            for dep in deps {
                prop_assert!(
                    pos[dep.as_str()] < target_pos,
                    "dependency `{dep}` must precede `{name}`"
                );
            }
        }
    }

    #[test]
    fn prop_affected_pruner_matches_reference_bfs_oracle(
        dag in random_dag_strategy(),
        changed_buckets in prop::collection::vec(0usize..6, 0..=4),
    ) {
        let mut targets = BTreeMap::new();
        let mut rev_adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, deps, sources, tier) in &dag {
            rev_adj.entry(name.clone()).or_default();
            for dep in deps {
                rev_adj.entry(dep.clone()).or_default().push(name.clone());
            }
            targets.insert(
                name.clone(),
                TargetConfig {
                    tier: *tier,
                    sources: sources.clone(),
                    deps: deps.clone(),
                    toolchain_hash: None,
                    command: vec!["true".to_owned()],
                    env_allowlist: Vec::new(),
                    outputs: Vec::new(),
                    timeout_secs: None,
                    lockfile: None,
                    env_layers: Vec::new(),
                },
            );
        }

        let graph = TargetGraph::from_config(ForgeConfig {
            forge: ForgeMetadata::default(),
            env_layers: BTreeMap::new(),
            targets,
        })?;
        let pruner = AffectedPruner::new(&graph);

        let mut paths = Vec::new();
        for bucket in &changed_buckets {
            paths.push(CanonicalPath::parse(&format!("pkg_{bucket}/src/lib.rs"))?);
        }

        let plan = pruner.prune_paths(&paths);

        // Reference BFS oracle starting from targets whose `pkg_<bucket>` matched `changed_buckets`.
        let changed_set: BTreeSet<usize> = changed_buckets.into_iter().collect();
        let mut oracle_direct = BTreeSet::new();
        let mut oracle_affected = BTreeSet::new();
        let mut queue = VecDeque::new();
        for (name, _, sources, _) in &dag {
            let matches = changed_set.iter().any(|b| sources.iter().any(|s| s == &format!("pkg_{b}/**/*.rs")));
            if matches {
                oracle_direct.insert(name.clone());
                if oracle_affected.insert(name.clone()) {
                    queue.push_back(name.clone());
                }
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(deps) = rev_adj.get(&cur) {
                for next in deps {
                    if oracle_affected.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }

        let plan_direct: BTreeSet<String> = plan.direct_targets.iter().cloned().collect();
        let plan_affected: BTreeSet<String> =
            plan.affected_names().into_iter().map(str::to_owned).collect();
        prop_assert_eq!(plan_direct, oracle_direct);
        prop_assert_eq!(plan_affected, oracle_affected);

        // Affected targets must preserve relative topological order.
        let topo = graph.topo_names();
        let mut topo_iter = topo.into_iter();
        for name in plan.affected_names() {
            let found = topo_iter.any(|candidate| candidate == name);
            prop_assert!(found, "affected target `{name}` out of topological order");
        }
    }

    #[test]
    fn prop_merkle_prune_equals_delta_prune_on_trimmed_stores(
        old_leaves in valid_leaf_set_strategy(),
        new_leaves in valid_leaf_set_strategy(),
    ) {
        let mut targets = BTreeMap::new();
        for ch in 'a'..='z' {
            let name = format!("dir_{ch}");
            targets.insert(
                name,
                TargetConfig {
                    tier: TargetTier::Fast,
                    sources: vec![format!("{ch}*/**/*.rs"), format!("{ch}*")],
                    deps: Vec::new(),
                    toolchain_hash: None,
                    command: vec!["true".to_owned()],
                    env_allowlist: Vec::new(),
                    outputs: Vec::new(),
                    timeout_secs: None,
                    lockfile: None,
                    env_layers: Vec::new(),
                },
            );
        }

        let graph = TargetGraph::from_config(ForgeConfig {
            forge: ForgeMetadata::default(),
            env_layers: BTreeMap::new(),
            targets,
        })?;
        let pruner = AffectedPruner::new(&graph);

        let old_snap = build_merkle_tree(old_leaves)?;
        let new_snap = build_merkle_tree(new_leaves)?;
        let (trimmed_old, trimmed_head) = trimmed_stores(&old_snap, &new_snap);

        let merkle_plan = pruner.prune_trees(
            Some(&old_snap.root),
            &new_snap.root,
            &trimmed_old,
            &trimmed_head,
        )?;
        let deltas = diff_trees(Some(&old_snap.root), Some(&new_snap.root), &trimmed_old, &trimmed_head)?;
        let delta_plan = pruner.prune_deltas(&deltas);

        prop_assert_eq!(merkle_plan.direct_targets, delta_plan.direct_targets);
        prop_assert_eq!(merkle_plan.affected_targets, delta_plan.affected_targets);
        prop_assert_eq!(merkle_plan.changed_paths, delta_plan.changed_paths);
    }
}

#[test]
fn default_toolchain_hash_probes_host_toolchain_deterministically() {
    let first = dvalin_forge::graph::default_toolchain_hash();
    let second = dvalin_forge::graph::default_toolchain_hash();
    assert_eq!(first, second);
    assert_eq!(first.len(), 64);
    assert!(
        first
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    let legacy_static = blake3::hash(b"rustc-1.85-stable").to_hex().to_string();
    assert_ne!(first, legacy_static);
}
