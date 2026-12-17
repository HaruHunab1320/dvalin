//! Integration tests for `LockfileAnalyzer` implementations (`pnpm`, `cargo`, `npm`, `uv`,
//! `generic`), fail-closed `AffectedPruner` per-package pruning, `ActionKey` cache hit
//! preservation, `OptimisticLandPipeline`, `BisectEngine`, and `WorkerDispatcher`.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use dvalin_cas::{LocalCasConfig, LocalNvmeCas};
use dvalin_core::{
    ActorId, BlobId, CanonicalPath, CasStore, ChangesetId, FileMode, LeafEntry, LeafKind, RefName,
    RepoId, TreeId, build_merkle_tree,
};
use dvalin_forge::action_cache::{ActionCache, ActionKeyInput, ExecutionRecord};
use dvalin_forge::bisect::{BatchCommit, CasObjectLookup};
use dvalin_forge::dispatcher::{
    DispatchSource, LocalFileQueue, WorkerDispatcher, WorkerDispatcherConfig,
};
use dvalin_forge::graph::{LockfileKind, TargetGraph};
use dvalin_forge::lockfile::{
    CargoLockfileAnalyzer, GenericLockfileAnalyzer, LockfileAnalyzer, LockfileError,
    LockfileRegistry, NpmLockfileAnalyzer, PnpmLockfileAnalyzer, UvLockfileAnalyzer,
    compute_importer_digest, digest_bytes,
};
use dvalin_forge::prune::{AffectedPruner, hash_to_blob_id};
use dvalin_forge::queue::{
    BatchStatus, CandidateGateOutcome, OptimisticLandPipeline, OptimisticQueueConfig,
};
use dvalin_forge::sandbox::SandboxConfig;
use dvalin_forge::worker::{WarmWorkerPool, WorkerPoolConfig};
use dvalin_proto::v1::{ClaimedForgeJob, ForgeJobSpec, ForgeJobStatus, ForgeTrustTier};
use dvalin_workspace::{LocalWorkspaceConfig, LocalWorkspaceProvider};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

async fn commit_files(
    cas: &dyn CasStore,
    files: &BTreeMap<CanonicalPath, Vec<u8>>,
) -> Result<(TreeId, CasObjectLookup), Box<dyn Error>> {
    let mut leaves = Vec::with_capacity(files.len());
    let mut lookup = CasObjectLookup::new();
    for (path, bytes) in files {
        let blob_id = cas.put_blob(bytes).await?;
        lookup.insert_blob(blob_id, bytes.clone());
        leaves.push(LeafEntry::new(
            path.clone(),
            FileMode::Regular,
            LeafKind::Blob {
                id: blob_id,
                size: u64::try_from(bytes.len())?,
            },
        )?);
    }
    let snapshot = build_merkle_tree(leaves)?;
    for (id, tree) in &snapshot.trees {
        let _ = cas.put_tree(tree).await?;
        lookup.insert_tree(*id, tree.clone());
    }
    Ok((snapshot.root, lookup))
}

type Harness = (Arc<LocalNvmeCas>, ActionCache, WarmWorkerPool, RepoId);

fn setup_forge_harness(temp: &TempDir, repo_name: &str) -> Result<Harness, Box<dyn Error>> {
    let cas = Arc::new(LocalNvmeCas::new(LocalCasConfig::new(
        temp.path().join("cas"),
    ))?);
    let action_cache = ActionCache::new(
        temp.path().join("action-cache"),
        Arc::clone(&cas) as Arc<dyn CasStore>,
    )?;
    let workspaces = Arc::new(LocalWorkspaceProvider::new(LocalWorkspaceConfig::new(
        temp.path().join("ws-cache"),
        temp.path().join("ws-roots"),
    )));
    let pool_cfg =
        WorkerPoolConfig::new(2).with_default_sandbox(SandboxConfig::new(Duration::from_secs(15)));
    let pool = WarmWorkerPool::new(pool_cfg, Arc::clone(&cas) as Arc<dyn CasStore>, workspaces)?;
    let repo_id = RepoId::parse(repo_name)?;
    Ok((cas, action_cache, pool, repo_id))
}

fn pnpm_v9_fixture(api_ver: &str, shared_ver: &str, shared_dev_ver: &str) -> String {
    format!(
        r"lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false
pnpmfileChecksum: sha256-pnpmfile-v1
packageExtensionsChecksum: sha256-pkgext-v1
patchedDependencies:
  react@18.2.0:
    hash: patch-react-v1
    path: patches/react@18.2.0.patch
importers:
  .:
    dependencies:
      clsx:
        specifier: ^2.0.0
        version: 2.0.0
  packages/shared:
    dependencies:
      zod:
        specifier: ^3.22.0
        version: {shared_ver}
    devDependencies:
      vitest:
        specifier: ^1.0.0
        version: {shared_dev_ver}
  packages/web:
    dependencies:
      '@acme/shared':
        specifier: workspace:*
        version: link:../shared
      react-dom:
        specifier: ^18.2.0
        version: 18.2.0(react@18.2.0)
  packages/api:
    dependencies:
      fastify:
        specifier: ^4.26.0
        version: {api_ver}
packages:
  clsx@2.0.0:
    resolution: {{integrity: sha512-clsx==}}
  zod@{shared_ver}:
    resolution: {{integrity: sha512-zod-{shared_ver}==, tarball: https://registry.example.org/zod-{shared_ver}.tgz}}
    engines: {{node: '>=16'}}
  vitest@{shared_dev_ver}:
    resolution: {{integrity: sha512-vitest-{shared_dev_ver}==}}
  react@18.2.0:
    resolution: {{integrity: sha512-react==}}
  react-dom@18.2.0:
    resolution: {{integrity: sha512-reactdom==}}
    peerDependencies:
      react: ^18.2.0
  fastify@{api_ver}:
    resolution: {{integrity: sha512-fastify-{api_ver}==}}
snapshots:
  clsx@2.0.0: {{}}
  zod@{shared_ver}: {{}}
  vitest@{shared_dev_ver}: {{}}
  react@18.2.0: {{}}
  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
  fastify@{api_ver}: {{}}
"
    )
}

#[test]
fn pnpm_v9_monorepo_selective_pruning_and_global_flags() -> TestResult {
    let analyzer = PnpmLockfileAnalyzer;

    let base_v9 = pnpm_v9_fixture("4.26.0", "3.22.4", "1.4.0");
    let bump_api = pnpm_v9_fixture("4.26.1", "3.22.4", "1.4.0");
    let bump_shared = pnpm_v9_fixture("4.26.0", "3.23.0", "1.4.0");
    let bump_shared_dev = pnpm_v9_fixture("4.26.0", "3.22.4", "1.5.0");

    let d_base = analyzer.analyze_importers(base_v9.as_bytes())?;
    let d_api = analyzer.analyze_importers(bump_api.as_bytes())?;
    let d_shared = analyzer.analyze_importers(bump_shared.as_bytes())?;
    let d_shared_dev = analyzer.analyze_importers(bump_shared_dev.as_bytes())?;

    // Bumping `fastify` affects ONLY `packages/api`.
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, ".")?,
        d_api.digest_for(LockfileKind::Pnpm, ".")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/shared")?,
        d_api.digest_for(LockfileKind::Pnpm, "packages/shared")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/web")?,
        d_api.digest_for(LockfileKind::Pnpm, "packages/web")?
    );
    assert_ne!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/api")?,
        d_api.digest_for(LockfileKind::Pnpm, "packages/api")?
    );

    // Bumping `zod` in `packages/shared` invalidates `packages/shared` AND `packages/web` (via `link:../shared`).
    assert_ne!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/shared")?,
        d_shared.digest_for(LockfileKind::Pnpm, "packages/shared")?
    );
    assert_ne!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/web")?,
        d_shared.digest_for(LockfileKind::Pnpm, "packages/web")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/api")?,
        d_shared.digest_for(LockfileKind::Pnpm, "packages/api")?
    );

    // Bumping `packages/shared` devDependency invalidates ONLY `packages/shared`, NOT `packages/web`!
    assert_ne!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/shared")?,
        d_shared_dev.digest_for(LockfileKind::Pnpm, "packages/shared")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/web")?,
        d_shared_dev.digest_for(LockfileKind::Pnpm, "packages/web")?
    );

    // Changing global settings / checksums / patch hash affects bound consumers.
    let changed_settings = base_v9.replace("autoInstallPeers: true", "autoInstallPeers: false");
    let d_settings = analyzer.analyze_importers(changed_settings.as_bytes())?;
    assert_ne!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/api")?,
        d_settings.digest_for(LockfileKind::Pnpm, "packages/api")?
    );

    let changed_patch = base_v9.replace("hash: patch-react-v1", "hash: patch-react-v2");
    let d_patch = analyzer.analyze_importers(changed_patch.as_bytes())?;
    assert_ne!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/web")?,
        d_patch.digest_for(LockfileKind::Pnpm, "packages/web")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/api")?,
        d_patch.digest_for(LockfileKind::Pnpm, "packages/api")?
    );
    assert!(matches!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/missing"),
        Err(LockfileError::MissingImporter {
            kind: LockfileKind::Pnpm,
            ..
        })
    ));
    Ok(())
}

#[test]
fn pnpm_v6_cycles_and_fail_closed_validation() -> TestResult {
    let analyzer = PnpmLockfileAnalyzer;

    // Cycle-safe `link:../...` between workspace importers.
    let cyclic_v9 = r"lockfileVersion: '9.0'
importers:
  packages/a:
    dependencies:
      b:
        specifier: workspace:*
        version: link:../b
  packages/b:
    dependencies:
      a:
        specifier: workspace:*
        version: link:../a
packages: {}
snapshots: {}
";
    let d_cyc = analyzer.analyze_importers(cyclic_v9.as_bytes())?;
    assert!(d_cyc.digest_for(LockfileKind::Pnpm, "packages/a").is_ok());
    assert!(d_cyc.digest_for(LockfileKind::Pnpm, "packages/b").is_ok());

    // pnpm v6 single-package root + monorepo support.
    let v6_single = r"lockfileVersion: '6.0'
dependencies:
  react-dom:
    specifier: ^18.2.0
    version: 18.2.0(react@18.2.0)
packages:
  /react@18.2.0:
    resolution: {integrity: sha512-react==}
  /react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-reactdom==}
    dependencies:
      react: 18.2.0
";
    let d_v6_single = analyzer.analyze_importers(v6_single.as_bytes())?;
    assert!(d_v6_single.digest_for(LockfileKind::Pnpm, ".").is_ok());

    let v6_mono = r"lockfileVersion: '6.0'
importers:
  packages/a:
    dependencies:
      foo:
        specifier: ^1.0.0
        version: 1.0.0
  packages/b:
    dependencies:
      bar:
        specifier: ^2.0.0
        version: 2.0.0
packages:
  /foo@1.0.0:
    resolution: {integrity: sha512-foo==}
  /bar@2.0.0:
    resolution: {integrity: sha512-bar==}
";
    let d_v6_mono = analyzer.analyze_importers(v6_mono.as_bytes())?;
    assert_ne!(
        d_v6_mono.digest_for(LockfileKind::Pnpm, "packages/a")?,
        d_v6_mono.digest_for(LockfileKind::Pnpm, "packages/b")?
    );

    // Unsupported version (v5.4) and unresolved dependency fail closed.
    let v5_err = analyzer.analyze_importers(b"lockfileVersion: '5.4'\npackages: {}\n");
    assert!(matches!(
        v5_err,
        Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Pnpm,
            ..
        })
    ));

    let dangling_v9 = r"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      ghost:
        specifier: ^1.0.0
        version: 1.0.0
packages: {}
snapshots: {}
";
    assert!(matches!(
        analyzer.analyze_importers(dangling_v9.as_bytes()),
        Err(LockfileError::Parse {
            kind: LockfileKind::Pnpm,
            ..
        })
    ));

    Ok(())
}

fn cargo_lock_fixture(version: u8, syn2_checksum: &str, core_dep_ver: &str) -> String {
    format!(
        r#"version = {version}

[[package]]
name = "crate-core"
version = "0.1.0"
dependencies = [
 "blake3",
]

[[package]]
name = "crate-web"
version = "0.1.0"
dependencies = [
 "crate-core",
 "syn 2.0.50",
]

[[package]]
name = "crate-legacy"
version = "0.1.0"
dependencies = [
 "syn 1.0.109 (registry+https://github.com/rust-lang/crates.io-index)",
]

[[package]]
name = "blake3"
version = "{core_dep_ver}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaa1111"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbb2222"

[[package]]
name = "syn"
version = "2.0.50"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{syn2_checksum}"
"#
    )
}

#[test]
fn cargo_lock_v3_v4_multi_version_and_fail_closed() -> TestResult {
    let analyzer = CargoLockfileAnalyzer;

    let base_v4 = cargo_lock_fixture(4, "cccc3333", "1.8.0");
    let bump_syn2 = cargo_lock_fixture(4, "cccc9999", "1.8.0");
    let bump_blake3 = cargo_lock_fixture(4, "cccc3333", "1.8.9");
    let v3_same = cargo_lock_fixture(3, "cccc3333", "1.8.0");

    let d_base = analyzer.analyze_importers(base_v4.as_bytes())?;
    let d_syn2 = analyzer.analyze_importers(bump_syn2.as_bytes())?;
    let d_blake = analyzer.analyze_importers(bump_blake3.as_bytes())?;
    let d_v3 = analyzer.analyze_importers(v3_same.as_bytes())?;

    assert_ne!(
        d_base.digest_for(LockfileKind::Cargo, "crate-web")?,
        d_v3.digest_for(LockfileKind::Cargo, "crate-web")?
    );

    // Bumping `syn 2.0.50` affects ONLY `crate-web`, leaving `crate-core` and `crate-legacy` unchanged.
    assert_eq!(
        d_base.digest_for(LockfileKind::Cargo, "crate-core")?,
        d_syn2.digest_for(LockfileKind::Cargo, "crate-core")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Cargo, "crate-legacy")?,
        d_syn2.digest_for(LockfileKind::Cargo, "crate-legacy")?
    );
    assert_ne!(
        d_base.digest_for(LockfileKind::Cargo, "crate-web")?,
        d_syn2.digest_for(LockfileKind::Cargo, "crate-web")?
    );

    // Bumping `blake3` affects `crate-core` AND `crate-web`, leaving `crate-legacy` unchanged.
    assert_ne!(
        d_base.digest_for(LockfileKind::Cargo, "crate-core")?,
        d_blake.digest_for(LockfileKind::Cargo, "crate-core")?
    );
    assert_ne!(
        d_base.digest_for(LockfileKind::Cargo, "crate-web")?,
        d_blake.digest_for(LockfileKind::Cargo, "crate-web")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Cargo, "crate-legacy")?,
        d_blake.digest_for(LockfileKind::Cargo, "crate-legacy")?
    );

    // Fail-closed on v2, unresolved dependency, and duplicate entries.
    assert!(matches!(
        analyzer
            .analyze_importers(b"version = 2\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n"),
        Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Cargo,
            ..
        })
    ));
    let unresolved = r#"
version = 4
[[package]]
name = "a"
version = "0.1.0"
dependencies = ["nonexistent"]
"#;
    assert!(matches!(
        analyzer.analyze_importers(unresolved.as_bytes()),
        Err(LockfileError::Parse {
            kind: LockfileKind::Cargo,
            ..
        })
    ));
    let duplicate = r#"
version = 4
[[package]]
name = "a"
version = "0.1.0"
[[package]]
name = "a"
version = "0.1.0"
"#;
    assert!(matches!(
        analyzer.analyze_importers(duplicate.as_bytes()),
        Err(LockfileError::Parse {
            kind: LockfileKind::Cargo,
            ..
        })
    ));

    Ok(())
}

fn npm_lock_fixture(version: u8, root_lodash_ver: &str, zod_ver: &str) -> String {
    format!(
        r#"{{
  "name": "acme-mono",
  "lockfileVersion": {version},
  "packages": {{
    "": {{
      "name": "acme-mono",
      "dependencies": {{
        "lodash": "^4.17.0"
      }}
    }},
    "packages/shared": {{
      "name": "@acme/shared",
      "version": "1.0.0",
      "dependencies": {{
        "zod": "^3.0.0"
      }},
      "devDependencies": {{
        "typescript": "^5.0.0"
      }}
    }},
    "packages/web": {{
      "name": "@acme/web",
      "version": "1.0.0",
      "dependencies": {{
        "@acme/shared": "*",
        "lodash": "^4.17.0"
      }}
    }},
    "packages/api": {{
      "name": "@acme/api",
      "version": "1.0.0",
      "dependencies": {{
        "lodash": "^4.17.0"
      }}
    }},
    "packages/web/node_modules/lodash": {{
      "version": "4.17.20",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
      "integrity": "sha512-nested-lodash=="
    }},
    "node_modules/@acme/shared": {{
      "resolved": "packages/shared",
      "link": true
    }},
    "node_modules/lodash": {{
      "version": "{root_lodash_ver}",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-{root_lodash_ver}.tgz",
      "integrity": "sha512-root-lodash-{root_lodash_ver}=="
    }},
    "node_modules/zod": {{
      "version": "{zod_ver}",
      "resolved": "https://registry.npmjs.org/zod/-/zod-{zod_ver}.tgz",
      "integrity": "sha512-zod-{zod_ver}=="
    }},
    "node_modules/typescript": {{
      "version": "5.4.0",
      "resolved": "https://registry.npmjs.org/typescript/-/typescript-5.4.0.tgz",
      "integrity": "sha512-ts==",
      "dev": true
    }}
  }}
}}"#
    )
}

#[test]
fn npm_v2_v3_hoisting_links_and_fail_closed() -> TestResult {
    let analyzer = NpmLockfileAnalyzer;

    let base_v3 = npm_lock_fixture(3, "4.17.21", "3.22.4");
    let bump_hoisted = npm_lock_fixture(3, "4.17.22", "3.22.4");
    let bump_zod = npm_lock_fixture(3, "4.17.21", "3.23.0");
    let base_v2 = npm_lock_fixture(2, "4.17.21", "3.22.4");

    let d_base = analyzer.analyze_importers(base_v3.as_bytes())?;
    let d_hoisted = analyzer.analyze_importers(bump_hoisted.as_bytes())?;
    let d_zod = analyzer.analyze_importers(bump_zod.as_bytes())?;
    let d_v2 = analyzer.analyze_importers(base_v2.as_bytes())?;

    assert!(d_v2.digest_for(LockfileKind::Npm, ".").is_ok());

    // Bumping hoisted root `node_modules/lodash` invalidates `.` and `packages/api`, NOT `packages/web`
    // (which resolves its own nested `packages/web/node_modules/lodash`).
    assert_ne!(
        d_base.digest_for(LockfileKind::Npm, ".")?,
        d_hoisted.digest_for(LockfileKind::Npm, ".")?
    );
    assert_ne!(
        d_base.digest_for(LockfileKind::Npm, "packages/api")?,
        d_hoisted.digest_for(LockfileKind::Npm, "packages/api")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Npm, "packages/web")?,
        d_hoisted.digest_for(LockfileKind::Npm, "packages/web")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Npm, "packages/shared")?,
        d_hoisted.digest_for(LockfileKind::Npm, "packages/shared")?
    );

    // Bumping `zod` invalidates `packages/shared` AND `packages/web` (via `link: true -> packages/shared`).
    assert_ne!(
        d_base.digest_for(LockfileKind::Npm, "packages/shared")?,
        d_zod.digest_for(LockfileKind::Npm, "packages/shared")?
    );
    assert_ne!(
        d_base.digest_for(LockfileKind::Npm, "packages/web")?,
        d_zod.digest_for(LockfileKind::Npm, "packages/web")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Npm, "packages/api")?,
        d_zod.digest_for(LockfileKind::Npm, "packages/api")?
    );

    // Fail-closed on v1 and malformed JSON.
    let v1 = r#"{"name":"x","lockfileVersion":1,"packages":{"":{}}}"#;
    assert!(matches!(
        analyzer.analyze_importers(v1.as_bytes()),
        Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Npm,
            ..
        })
    ));
    assert!(matches!(
        analyzer.analyze_importers(b"{bad json"),
        Err(LockfileError::Parse {
            kind: LockfileKind::Npm,
            ..
        })
    ));

    Ok(())
}

fn uv_lock_fixture(version: i64, httpx_wheel_hash: &str, shared_dev_ver: &str) -> String {
    format!(
        r#"version = {version}
requires-python = ">=3.11"

[manifest]
members = ["app", "shared", "worker"]

[[package]]
name = "app"
version = "0.1.0"
source = {{ editable = "packages/app" }}
dependencies = [
  {{ name = "shared" }},
  {{ name = "httpx", version = "0.27.0", marker = "python_version >= '3.11'" }},
]

[[package]]
name = "shared"
version = "0.1.0"
source = {{ editable = "packages/shared" }}

[package.dev-dependencies]
dev = [
  {{ name = "pytest", version = "{shared_dev_ver}" }},
]

[[package]]
name = "worker"
version = "0.1.0"
source = {{ editable = "packages/worker" }}

[package.optional-dependencies]
fast = [
  {{ name = "orjson" }},
]

[[package]]
name = "httpx"
version = "0.27.0"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://pypi.org/httpx-0.27.0.tar.gz", hash = "sha256:sdist1" }}
wheels = [
  {{ url = "https://pypi.org/httpx-0.27.0-py3-none-any.whl", hash = "{httpx_wheel_hash}" }},
]

[[package]]
name = "orjson"
version = "3.10.0"
source = {{ registry = "https://pypi.org/simple" }}

[[package]]
name = "pytest"
version = "{shared_dev_ver}"
source = {{ registry = "https://pypi.org/simple" }}
"#
    )
}

#[test]
fn uv_v1_workspace_and_fail_closed() -> TestResult {
    let analyzer = UvLockfileAnalyzer;

    let base = uv_lock_fixture(1, "sha256:wheel-aaa", "8.1.0");
    let bump_wheel = uv_lock_fixture(1, "sha256:wheel-bbb", "8.1.0");
    let bump_shared_dev = uv_lock_fixture(1, "sha256:wheel-aaa", "8.2.0");

    let d_base = analyzer.analyze_importers(base.as_bytes())?;
    let d_wheel = analyzer.analyze_importers(bump_wheel.as_bytes())?;
    let d_dev = analyzer.analyze_importers(bump_shared_dev.as_bytes())?;

    // Wheel hash bump in `httpx` invalidates ONLY `app`.
    assert_ne!(
        d_base.digest_for(LockfileKind::Uv, "app")?,
        d_wheel.digest_for(LockfileKind::Uv, "app")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Uv, "shared")?,
        d_wheel.digest_for(LockfileKind::Uv, "shared")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Uv, "worker")?,
        d_wheel.digest_for(LockfileKind::Uv, "worker")?
    );

    // `shared`'s dev-dependency bump invalidates ONLY `shared`, NOT `app` or `worker`.
    assert_ne!(
        d_base.digest_for(LockfileKind::Uv, "shared")?,
        d_dev.digest_for(LockfileKind::Uv, "shared")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Uv, "app")?,
        d_dev.digest_for(LockfileKind::Uv, "app")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Uv, "worker")?,
        d_dev.digest_for(LockfileKind::Uv, "worker")?
    );

    // Fail-closed on v2 and unresolved dependency.
    assert!(matches!(
        analyzer.analyze_importers(uv_lock_fixture(2, "sha256:x", "8.1.0").as_bytes()),
        Err(LockfileError::UnsupportedVersion {
            kind: LockfileKind::Uv,
            ..
        })
    ));
    let dangling = "version = 1\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [{ name = \"missing\" }]\n";
    assert!(matches!(
        analyzer.analyze_importers(dangling.as_bytes()),
        Err(LockfileError::Parse {
            kind: LockfileKind::Uv,
            ..
        })
    ));

    Ok(())
}

#[test]
fn generic_analyzer_registry_helpers_and_size_limits() -> TestResult {
    let registry = LockfileRegistry::new();
    for kind in [
        LockfileKind::Pnpm,
        LockfileKind::Cargo,
        LockfileKind::Npm,
        LockfileKind::Uv,
        LockfileKind::Generic,
    ] {
        assert!(registry.get(kind).is_some(), "missing analyzer for {kind}");
    }

    let generic = GenericLockfileAnalyzer;
    let payload = b"arbitrary custom lockfile bytes";
    let digest_map = generic.analyze_importers(payload)?;
    assert!(digest_map.whole_file_only);
    assert_eq!(digest_map.file_digest, digest_bytes(payload));
    assert_eq!(
        digest_map.digest_for(LockfileKind::Generic, "any-importer")?,
        digest_bytes(payload)
    );

    let d1 = compute_importer_digest(LockfileKind::Pnpm, "packages/a", b"payload");
    let d2 = compute_importer_digest(LockfileKind::Pnpm, "packages/b", b"payload");
    assert_ne!(d1, d2);

    assert!(matches!(
        registry.analyze(LockfileKind::Generic, payload, 4, "custom.lock"),
        Err(LockfileError::SizeLimitExceeded {
            actual_bytes: 31,
            max_bytes: 4,
            ..
        })
    ));
    Ok(())
}

#[tokio::test]
async fn end_to_end_pruning_action_cache_queue_and_dispatcher_preserve_unaffected_hits()
-> TestResult {
    let temp = TempDir::new()?;
    let (cas, action_cache, pool, repo_id) = setup_forge_harness(&temp, "lockfile-monorepo")?;

    let manifest = r#"
[forge]
toolchain_hash = "tc-lock-v1"

[forge.lockfiles.pnpm]
kind = "pnpm"
path = "pnpm-lock.yaml"

[targets.shared]
tier = "fast"
sources = ["packages/shared/src/**"]
command = ["/bin/sh", "-c", "cat packages/shared/src/index.ts > shared.out"]
outputs = ["shared.out"]

[targets.shared.lockfile]
name = "pnpm"
importer = "packages/shared"

[targets.web]
tier = "fast"
deps = ["shared"]
sources = ["packages/web/src/**"]
command = ["/bin/sh", "-c", "cat packages/web/src/index.ts > web.out"]
outputs = ["web.out"]

[targets.web.lockfile]
name = "pnpm"
importer = "packages/web"

[targets.api]
tier = "heavy"
sources = ["packages/api/src/**"]
command = ["/bin/sh", "-c", "cat packages/api/src/index.ts > api.out"]
outputs = ["api.out"]

[targets.api.lockfile]
name = "pnpm"
importer = "packages/api"

[targets.docs]
tier = "fast"
sources = ["docs/**"]
command = ["/bin/sh", "-c", "cat docs/readme.md > docs.out"]
outputs = ["docs.out"]
"#;

    let graph = Arc::new(TargetGraph::from_toml_str(manifest)?);
    let pruner = AffectedPruner::new(&graph);

    let mut base_files = BTreeMap::new();
    base_files.insert(
        CanonicalPath::parse("dvalin.toml")?,
        manifest.as_bytes().to_vec(),
    );
    base_files.insert(
        CanonicalPath::parse("pnpm-lock.yaml")?,
        pnpm_v9_fixture("4.26.0", "3.22.4", "1.4.0").into_bytes(),
    );
    base_files.insert(
        CanonicalPath::parse("packages/shared/src/index.ts")?,
        b"export const x = 1;\n".to_vec(),
    );
    base_files.insert(
        CanonicalPath::parse("packages/web/src/index.ts")?,
        b"export const w = 1;\n".to_vec(),
    );
    base_files.insert(
        CanonicalPath::parse("packages/api/src/index.ts")?,
        b"export const a = 1;\n".to_vec(),
    );
    base_files.insert(
        CanonicalPath::parse("docs/readme.md")?,
        b"# Docs\n".to_vec(),
    );

    let (base_tree, base_lookup) = commit_files(cas.as_ref(), &base_files).await?;

    // Commit 2: bump ONLY `api`'s dependency in `pnpm-lock.yaml`.
    let mut bump_api_files = base_files.clone();
    bump_api_files.insert(
        CanonicalPath::parse("pnpm-lock.yaml")?,
        pnpm_v9_fixture("4.26.1", "3.22.4", "1.4.0").into_bytes(),
    );
    let (bump_api_tree, bump_api_lookup) = commit_files(cas.as_ref(), &bump_api_files).await?;

    // Blob-less prune fails closed on ALL bound targets while keeping `docs` pruned.
    let blobless_plan = pruner.prune_trees(
        Some(&base_tree),
        &bump_api_tree,
        &base_lookup,
        &bump_api_lookup,
    )?;
    assert_eq!(blobless_plan.affected_names(), vec!["api", "shared", "web"]);
    assert!(!blobless_plan.contains_target("docs"));

    // Blob-aware prune selects ONLY `api`!
    let selective_plan = pruner.prune_trees_with_blobs(
        Some(&base_tree),
        &bump_api_tree,
        &base_lookup,
        &bump_api_lookup,
        &base_lookup,
        &bump_api_lookup,
    )?;
    assert_eq!(selective_plan.direct_targets, vec!["api".to_owned()]);
    assert_eq!(selective_plan.affected_names(), vec!["api"]);

    // Verify `all_target_input_digests_with_blobs` preserves identical digests for `shared`, `web`, `docs`.
    let base_digests =
        pruner.all_target_input_digests_with_blobs(&base_tree, &base_lookup, &base_lookup)?;
    let api_digests = pruner.all_target_input_digests_with_blobs(
        &bump_api_tree,
        &bump_api_lookup,
        &bump_api_lookup,
    )?;
    assert_eq!(base_digests["shared"], api_digests["shared"]);
    assert_eq!(base_digests["web"], api_digests["web"]);
    assert_eq!(base_digests["docs"], api_digests["docs"]);
    assert_ne!(base_digests["api"], api_digests["api"]);

    // Warm the `ActionCache` for all targets on `base_tree` via `WorkerDispatcher`.
    let target_ref = RefName::parse("refs/heads/main")?;
    let actor = ActorId::parse("agent:lockfile-test")?;
    let queue_dir = temp.path().join("file-queue");
    let file_queue = LocalFileQueue::open(&queue_dir)?;
    let dispatcher = WorkerDispatcher::new(
        WorkerDispatcherConfig::new("worker-lock-test"),
        DispatchSource::FileQueue(file_queue.clone()),
        Arc::clone(&cas) as Arc<dyn CasStore>,
        action_cache.clone(),
        pool.clone(),
    )?;

    file_queue.enqueue(&ClaimedForgeJob {
        job_id: "job-base".to_owned(),
        lease_id: "lease-base".to_owned(),
        lease_expires_at_ms: 9_999_999_999_999,
        spec: ForgeJobSpec {
            repo: repo_id.clone(),
            target_ref: target_ref.clone(),
            base_tree: None,
            head_tree: base_tree,
            trust_tier: ForgeTrustTier::Main,
            requested_by: actor.clone(),
            targets: Vec::new(),
        },
    })?;
    let base_reports = dispatcher.run_once(1).await?;
    assert_eq!(base_reports.len(), 1);
    assert_eq!(base_reports[0].status, ForgeJobStatus::Passed);
    assert_eq!(base_reports[0].outcomes.len(), 4);
    assert!(base_reports[0].outcomes.iter().all(|o| !o.cache_hit));

    // Dispatch `bump_api_tree` against `base_tree`: ONLY `api` is selected and runs; all untouched
    // targets (`shared`, `web`, `docs`) stay 100% cached if explicitly requested!
    file_queue.enqueue(&ClaimedForgeJob {
        job_id: "job-bump-api".to_owned(),
        lease_id: "lease-bump-api".to_owned(),
        lease_expires_at_ms: 9_999_999_999_999,
        spec: ForgeJobSpec {
            repo: repo_id.clone(),
            target_ref: target_ref.clone(),
            base_tree: Some(base_tree),
            head_tree: bump_api_tree,
            trust_tier: ForgeTrustTier::Main,
            requested_by: actor.clone(),
            targets: Vec::new(),
        },
    })?;
    let api_reports = dispatcher.run_once(1).await?;
    assert_eq!(api_reports[0].status, ForgeJobStatus::Passed);
    assert_eq!(api_reports[0].outcomes.len(), 1);
    assert_eq!(api_reports[0].outcomes[0].target_name, "api");
    assert!(!api_reports[0].outcomes[0].cache_hit);

    // Explicitly request all 4 targets on `bump_api_tree`: `docs`, `shared`, `web`, AND `api` (now cached)
    // all serve 100% ActionCache hits!
    file_queue.enqueue(&ClaimedForgeJob {
        job_id: "job-verify-hits".to_owned(),
        lease_id: "lease-verify-hits".to_owned(),
        lease_expires_at_ms: 9_999_999_999_999,
        spec: ForgeJobSpec {
            repo: repo_id.clone(),
            target_ref,
            base_tree: Some(base_tree),
            head_tree: bump_api_tree,
            trust_tier: ForgeTrustTier::Main,
            requested_by: actor,
            targets: vec![
                "shared".to_owned(),
                "web".to_owned(),
                "api".to_owned(),
                "docs".to_owned(),
            ],
        },
    })?;
    let hit_reports = dispatcher.run_once(1).await?;
    assert_eq!(hit_reports[0].outcomes.len(), 4);
    assert!(
        hit_reports[0].outcomes.iter().all(|o| o.cache_hit),
        "expected 100% ActionCache hits across unaffected targets and newly cached `api`: {:?}",
        hit_reports[0].outcomes
    );

    // Verify `OptimisticLandPipeline` fast-gate skips `Fast` targets when only Heavy `api` dep bumped,
    // and flushes ONLY Heavy `api`.
    let pipeline = OptimisticLandPipeline::new(
        OptimisticQueueConfig::new(1),
        Arc::clone(&graph),
        action_cache.clone(),
        pool.clone(),
        Arc::clone(&cas) as Arc<dyn CasStore>,
        repo_id.clone(),
        base_tree,
    )?;
    let gate = pipeline
        .submit_candidate(BatchCommit::new(
            ChangesetId::hash_canonical(b"commit-bump-api"),
            base_tree,
            bump_api_tree,
            vec![CanonicalPath::parse("pnpm-lock.yaml")?],
            "bump fastify for api only",
        ))
        .await?;
    match gate {
        CandidateGateOutcome::OptimisticallyLanded {
            checked_targets, ..
        } => {
            assert!(
                checked_targets.is_empty(),
                "no Fast targets should run when only Heavy `api` dep changed: {checked_targets:?}"
            );
        }
        other @ CandidateGateOutcome::RejectedFastGate { .. } => {
            return Err(format!("expected OptimisticallyLanded, got {other:?}").into());
        }
    }
    let batch = pipeline.flush_heavy_batch().await?;
    assert_eq!(batch.status, BatchStatus::Passed);
    assert_eq!(batch.checked_targets, vec!["api".to_owned()]);
    assert_eq!(batch.cache_hits, 1);

    // Commit 3: bump `shared`'s dep -> invalidates BOTH `shared` and `web`, leaving `api` and `docs` untouched!
    let mut bump_shared_files = base_files.clone();
    bump_shared_files.insert(
        CanonicalPath::parse("pnpm-lock.yaml")?,
        pnpm_v9_fixture("4.26.0", "3.23.0", "1.4.0").into_bytes(),
    );
    let (bump_shared_tree, bump_shared_lookup) =
        commit_files(cas.as_ref(), &bump_shared_files).await?;
    let shared_plan = pruner.prune_trees_with_blobs(
        Some(&base_tree),
        &bump_shared_tree,
        &base_lookup,
        &bump_shared_lookup,
        &base_lookup,
        &bump_shared_lookup,
    )?;
    assert_eq!(shared_plan.affected_names(), vec!["shared", "web"]);

    // Commit 4: corrupt `pnpm-lock.yaml` -> fails closed, invalidating ALL bound targets (`shared`, `web`, `api`)
    // while keeping unbound `docs` pruned, and computing safe fallback digests.
    let mut corrupt_files = base_files;
    corrupt_files.insert(
        CanonicalPath::parse("pnpm-lock.yaml")?,
        b"lockfileVersion: '9.0'\n\timporters: bad\n".to_vec(),
    );
    let (corrupt_tree, corrupt_lookup) = commit_files(cas.as_ref(), &corrupt_files).await?;
    let corrupt_plan = pruner.prune_trees_with_blobs(
        Some(&base_tree),
        &corrupt_tree,
        &base_lookup,
        &corrupt_lookup,
        &base_lookup,
        &corrupt_lookup,
    )?;
    assert_eq!(corrupt_plan.affected_names(), vec!["api", "shared", "web"]);
    assert!(!corrupt_plan.contains_target("docs"));

    let fallback_digests = pruner.resolve_lockfile_digests_from_tree(
        &corrupt_tree,
        &corrupt_lookup,
        &corrupt_lookup,
    )?;
    assert_eq!(fallback_digests.get("docs"), Some(&None));
    let corrupt_blob_id = BlobId::hash_bytes(b"lockfileVersion: '9.0'\n\timporters: bad\n");
    assert_eq!(fallback_digests.get("api"), Some(&Some(corrupt_blob_id)));

    let key_base = ActionKeyInput::new(
        "docs",
        hash_to_blob_id(base_digests["docs"]),
        "tc-lock-v1",
        ["true"],
    )
    .with_importer_dep_digest(None)
    .compute_key()?;
    let key_corrupt = ActionKeyInput::new(
        "docs",
        hash_to_blob_id(
            pruner.all_target_input_digests_with_blobs(
                &corrupt_tree,
                &corrupt_lookup,
                &corrupt_lookup,
            )?["docs"],
        ),
        "tc-lock-v1",
        ["true"],
    )
    .with_importer_dep_digest(fallback_digests["docs"])
    .compute_key()?;
    assert_eq!(key_base, key_corrupt);

    Ok(())
}

#[tokio::test]
async fn bisect_engine_with_lockfiles_preserves_cache_hits_and_isolates_culprit() -> TestResult {
    let temp = TempDir::new()?;
    let (cas, action_cache, pool, repo_id) = setup_forge_harness(&temp, "lockfile-bisect")?;

    let manifest = r#"
[forge]
toolchain_hash = "tc-bisect-v1"

[forge.lockfiles.pnpm]
kind = "pnpm"
path = "pnpm-lock.yaml"

[targets.shared]
sources = ["packages/shared/src/**"]
command = ["/bin/sh", "-c", "cat packages/shared/src/index.ts > /dev/null"]

[targets.shared.lockfile]
name = "pnpm"
importer = "packages/shared"

[targets.api]
sources = ["packages/api/src/**"]
command = ["/bin/sh", "-c", "if grep -q 4.26.999 pnpm-lock.yaml; then exit 1; fi"]

[targets.api.lockfile]
name = "pnpm"
importer = "packages/api"
"#;

    let graph = Arc::new(TargetGraph::from_toml_str(manifest)?);
    let mut base_files = BTreeMap::new();
    base_files.insert(
        CanonicalPath::parse("dvalin.toml")?,
        manifest.as_bytes().to_vec(),
    );
    base_files.insert(
        CanonicalPath::parse("pnpm-lock.yaml")?,
        pnpm_v9_fixture("4.26.0", "3.22.4", "1.4.0").into_bytes(),
    );
    base_files.insert(
        CanonicalPath::parse("packages/shared/src/index.ts")?,
        b"export const ok = true;\n".to_vec(),
    );
    base_files.insert(
        CanonicalPath::parse("packages/api/src/index.ts")?,
        b"export const api = true;\n".to_vec(),
    );
    let (base_tree, _) = commit_files(cas.as_ref(), &base_files).await?;

    // Commit 1: bumps `shared` (passes).
    let mut c1_files = base_files.clone();
    c1_files.insert(
        CanonicalPath::parse("pnpm-lock.yaml")?,
        pnpm_v9_fixture("4.26.0", "3.23.0", "1.4.0").into_bytes(),
    );
    let (c1_tree, _) = commit_files(cas.as_ref(), &c1_files).await?;

    // Commit 2 (culprit): bumps `api` to failing version `4.26.999`.
    let mut c2_files = c1_files.clone();
    c2_files.insert(
        CanonicalPath::parse("pnpm-lock.yaml")?,
        pnpm_v9_fixture("4.26.999", "3.23.0", "1.4.0").into_bytes(),
    );
    let (c2_tree, _) = commit_files(cas.as_ref(), &c2_files).await?;

    // Commit 3: touches `shared` source only (still failing due to Commit 2).
    let mut c3_files = c2_files.clone();
    c3_files.insert(
        CanonicalPath::parse("packages/shared/src/index.ts")?,
        b"export const ok = 2;\n".to_vec(),
    );
    let (c3_tree, _) = commit_files(cas.as_ref(), &c3_files).await?;

    let bisect = dvalin_forge::bisect::BisectEngine::new(
        graph,
        action_cache,
        pool,
        Arc::clone(&cas) as Arc<dyn CasStore>,
        repo_id,
    );
    let commits = vec![
        BatchCommit::new(
            ChangesetId::hash_canonical(b"c1"),
            base_tree,
            c1_tree,
            vec![CanonicalPath::parse("pnpm-lock.yaml")?],
            "c1 bump shared",
        ),
        BatchCommit::new(
            ChangesetId::hash_canonical(b"c2"),
            c1_tree,
            c2_tree,
            vec![CanonicalPath::parse("pnpm-lock.yaml")?],
            "c2 bump api broken",
        ),
        BatchCommit::new(
            ChangesetId::hash_canonical(b"c3"),
            c2_tree,
            c3_tree,
            vec![CanonicalPath::parse("packages/shared/src/index.ts")?],
            "c3 shared edit",
        ),
    ];

    let report = bisect
        .bisect(&dvalin_forge::bisect::BisectRequest::new(
            base_tree, commits,
        ))
        .await?;
    assert_eq!(report.culprit_index, 1);
    assert_eq!(report.failed_targets, vec!["api".to_owned()]);
    assert!(
        report.cache_hits >= 1,
        "expected ActionCache hit for unchanged `api` on c1 or `shared` on c2: {report:?}"
    );
    Ok(())
}

fn pnpm_override_fixture(override_section: &str, sysinfo_ver: &str) -> String {
    format!(
        r"lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
{override_section}importers:
  .:
    dependencies: {{}}
  packages/a:
    dependencies:
      '@opentelemetry/instrumentation':
        specifier: ^0.52.0
        version: 0.52.0
  packages/b:
    dependencies:
      zod:
        specifier: ^4.0.0
        version: 4.0.0
  packages/app:
    dependencies: {{}}
packages:
  '@opentelemetry/instrumentation@0.52.0':
    resolution: {{integrity: sha512-otel==}}
  systeminformation@{sysinfo_ver}:
    resolution: {{integrity: sha512-sysinfo-{sysinfo_ver}==}}
  zod@4.0.0:
    resolution: {{integrity: sha512-zod-4==}}
snapshots:
  '@opentelemetry/instrumentation@0.52.0':
    dependencies:
      systeminformation: {sysinfo_ver}
  systeminformation@{sysinfo_ver}: {{}}
  zod@4.0.0: {{}}
"
    )
}

async fn verify_override_pruning_and_action_cache(
    base_lock: &str,
    bumped_lock: &str,
) -> TestResult {
    let temp = TempDir::new()?;
    let (cas, action_cache, _pool, _repo_id) = setup_forge_harness(&temp, "pnpm-override-repo")?;
    let manifest = r#"
[forge]
toolchain_hash = "tc-override"
[forge.lockfiles.pnpm]
kind = "pnpm"
path = "pnpm-lock.yaml"
[targets.a]
tier = "fast"
sources = ["packages/a/**"]
command = ["echo", "a"]
[targets.a.lockfile]
name = "pnpm"
importer = "packages/a"
[targets.b]
tier = "fast"
sources = ["packages/b/**"]
command = ["echo", "b"]
[targets.b.lockfile]
name = "pnpm"
importer = "packages/b"
[targets.app]
tier = "heavy"
deps = ["a"]
sources = ["packages/app/**"]
command = ["echo", "app"]
"#;
    let graph = TargetGraph::from_toml_str(manifest)?;
    let pruner = AffectedPruner::new(&graph);

    let mut base_files = BTreeMap::from([
        (
            CanonicalPath::parse("dvalin.toml")?,
            manifest.as_bytes().to_vec(),
        ),
        (
            CanonicalPath::parse("pnpm-lock.yaml")?,
            base_lock.as_bytes().to_vec(),
        ),
        (
            CanonicalPath::parse("packages/a/index.ts")?,
            b"export const a = 1;\n".to_vec(),
        ),
        (
            CanonicalPath::parse("packages/b/index.ts")?,
            b"export const b = 1;\n".to_vec(),
        ),
        (
            CanonicalPath::parse("packages/app/index.ts")?,
            b"export const app = 1;\n".to_vec(),
        ),
    ]);
    let (base_tree, base_lookup) = commit_files(cas.as_ref(), &base_files).await?;
    base_files.insert(
        CanonicalPath::parse("pnpm-lock.yaml")?,
        bumped_lock.as_bytes().to_vec(),
    );
    let (bumped_tree, bumped_lookup) = commit_files(cas.as_ref(), &base_files).await?;

    let plan = pruner.prune_trees_with_blobs(
        Some(&base_tree),
        &bumped_tree,
        &base_lookup,
        &bumped_lookup,
        &base_lookup,
        &bumped_lookup,
    )?;
    assert_eq!(plan.direct_targets, vec!["a".to_owned()]);
    assert_eq!(plan.affected_names(), vec!["a", "app"]);
    assert!(!plan.contains_target("b"));

    let base_inputs = pruner.all_target_input_digests_from_tree(&base_tree, &base_lookup)?;
    let bumped_inputs = pruner.all_target_input_digests_from_tree(&bumped_tree, &bumped_lookup)?;
    let base_imps =
        pruner.resolve_lockfile_digests_from_tree(&base_tree, &base_lookup, &base_lookup)?;
    let bumped_imps =
        pruner.resolve_lockfile_digests_from_tree(&bumped_tree, &bumped_lookup, &bumped_lookup)?;
    assert_ne!(base_imps["a"], bumped_imps["a"]);
    assert_eq!(base_imps["b"], bumped_imps["b"]);

    let make_key = |name: &str, input: blake3::Hash, imp: Option<BlobId>| {
        ActionKeyInput::new(name, hash_to_blob_id(input), "tc-override", ["echo", name])
            .with_importer_dep_digest(imp)
            .compute_key()
    };
    let ws = temp.path().join("empty-ws");
    std::fs::create_dir_all(&ws)?;
    let empty_outputs: Vec<String> = Vec::new();
    for (target, bytes) in [("a", b"ok-a".as_slice()), ("b", b"ok-b".as_slice())] {
        let key = make_key(target, base_inputs[target], base_imps[target])?;
        let _ = action_cache
            .record_execution(ExecutionRecord::new(
                key,
                0,
                bytes,
                b"",
                &ws,
                &empty_outputs,
                5,
            ))
            .await?;
    }

    let otel_bumped_key = make_key("a", bumped_inputs["a"], bumped_imps["a"])?;
    let zod_bumped_key = make_key("b", bumped_inputs["b"], bumped_imps["b"])?;
    assert!(action_cache.get(&otel_bumped_key).await?.is_none());
    assert!(action_cache.get(&zod_bumped_key).await?.is_some());
    Ok(())
}

#[tokio::test]
async fn pnpm_override_only_invalidates_importers_using_overridden_package() -> TestResult {
    let analyzer = PnpmLockfileAnalyzer;
    let base_lock = pnpm_override_fixture("", "5.33.8");
    let override_section = "overrides:\n  systeminformation: ^5.33.16\n";
    let bumped_lock = pnpm_override_fixture(override_section, "5.33.18");
    let unused_override = pnpm_override_fixture("overrides:\n  unused-pkg: ^9.0.0\n", "5.33.8");

    let d_base = analyzer.analyze_importers(base_lock.as_bytes())?;
    let d_bumped = analyzer.analyze_importers(bumped_lock.as_bytes())?;
    let d_unused = analyzer.analyze_importers(unused_override.as_bytes())?;

    // Bumping `systeminformation` via `overrides` invalidates `packages/a`, leaving `packages/b` identical.
    assert_ne!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/a")?,
        d_bumped.digest_for(LockfileKind::Pnpm, "packages/a")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/b")?,
        d_bumped.digest_for(LockfileKind::Pnpm, "packages/b")?
    );

    // An override for an unrelated package leaves both importers' digests unchanged.
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/a")?,
        d_unused.digest_for(LockfileKind::Pnpm, "packages/a")?
    );
    assert_eq!(
        d_base.digest_for(LockfileKind::Pnpm, "packages/b")?,
        d_unused.digest_for(LockfileKind::Pnpm, "packages/b")?
    );

    // CRLF (`\r\n`) lockfiles parse cleanly and produce identical per-importer digests to LF (`\n`).
    for (lf_str, lf_map) in [(&base_lock, &d_base), (&bumped_lock, &d_bumped)] {
        let crlf = lf_str.replace('\n', "\r\n");
        let crlf_map = analyzer.analyze_importers(crlf.as_bytes())?;
        for imp in [".", "packages/a", "packages/b", "packages/app"] {
            assert_eq!(
                lf_map.digest_for(LockfileKind::Pnpm, imp)?,
                crlf_map.digest_for(LockfileKind::Pnpm, imp)?
            );
        }
    }

    verify_override_pruning_and_action_cache(&base_lock, &bumped_lock).await?;
    Ok(())
}
