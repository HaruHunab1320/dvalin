# ADR-0003: Ecosystem-Agnostic Lockfile Pruning, Shared `EnvLayerCache`, and `dvalind` Git Bridge CLI

- **Status:** Accepted
- **Date:** 2026-12-17
- **Affected Crates:** `dvalin-forge`, `dvalin-workspace`, `dvalin-git-bridge`, `dvalin-server`, `dvalin-sim`

## Context

End-to-end replay against a 22-package TypeScript/pnpm monorepo highlighted three real-world monorepo bottlenecks that Dvalin must solve generically without hardcoding a single language ecosystem:

1. **Coarse lockfile invalidation:** A single dependency bump in a shared root lockfile (`pnpm-lock.yaml`, `package-lock.json`, `Cargo.lock`, `uv.lock`, etc.) changes the lockfile path, invalidating every target whose globs or `[forge].config_path` touch it even when 21 of 22 packages have identical resolved dependency subgraphs.
2. **Repeated dependency installation in ephemeral workers:** Materializing fresh Copy-on-Write (CoW) workspaces per CI job means regenerating `node_modules` or Python `.venv` trees takes tens of seconds per run unless the host worker shares an immutable, trust-tier-isolated environment layer cache hydrated via native CoW clones.
3. **Library-only Git bridge & `--full-tree` overhead:** `dvalin-git-bridge` lacked `dvalind` CLI entrypoints (`import-git`, `mirror-git`) with audit logging, and `--full-tree` fast-export re-emits unchanged repository blobs on every commit of a multi-commit import.

## Decision Drivers

- Maintain `AGENTS.md` constraints: `unsafe_code = "forbid"`, `thiserror` in library crates, zero C/OpenSSL/libyaml dependencies (`cargo-deny` clean), and pure-Rust `dvalin-core` isolation.
- Fail closed on lockfile analysis and cache keys: any unknown format, unsupported lockfile version, corrupt payload, or missing importer MUST fall back to whole-file `BLAKE3` invalidation rather than risking a false cache hit.
- Enforce strict trust-tier isolation on shared environment layers (`main` vs `pr`), identical host-env ceiling intersection, and symlink containment inside workspace roots.
- Keep all `dvalin.toml` and `ActionKey` extensions backward-compatible via `#[serde(default)]`.

## Decision

### 1. Declarative `dvalin.toml` Schema Extensions (`dvalin-forge::graph`)

- **`[forge.lockfiles.<alias>]` (`ForgeMetadata::lockfiles`):**
  - `kind`: `"pnpm" | "cargo" | "npm" | "uv" | "generic"` (`LockfileKind`).
  - `path`: canonical repo-relative lockfile path (e.g., `"pnpm-lock.yaml"`, `"Cargo.lock"`, `"package-lock.json"`, `"uv.lock"`).
  - `max_bytes`: optional parser input ceiling (defaults to `64 MiB`).
- **`[targets.<name>.lockfile]` (`TargetConfig::lockfile` / `TargetSpec::lockfile`):**
  - `name`: declared lockfile alias under `[forge.lockfiles]`.
  - `importer`: resolved importer identifier (package path such as `"."` / `"packages/web"` for JS ecosystems, or workspace crate/member name for Cargo/`uv`).
- **`[env_layers.<name>]` (`ForgeConfig::env_layers`):**
  - `key_files`: non-empty list of repo-relative glob patterns (`package.json`, `pnpm-lock.yaml`, `uv.lock`, etc.) hashed into the deterministic layer key.
  - `install_command`: non-empty argv vector installing dependencies into the ephemeral build workspace.
  - `mount_paths`: non-empty list of repo-relative directories/globs (`"node_modules"`, `".venv"`, `"packages/*/node_modules"`) captured and CoW-hydrated.
  - `mode`: `"cow"` (default writable CoW clone) or `"readonly"` (read-only CoW directories during target execution).
  - `env_allowlist`: requested host env names (strictly intersected with operator `env_ceiling_allowlist`).
  - `timeout_secs` and `toolchain_hash`: optional layer build overrides (defaulting to `[forge]` values).
- **`[targets.<name>].env_layers` (`TargetConfig::env_layers` / `TargetSpec::env_layers`):**
  - List of declared `[env_layers.<name>]` entries hydrated before target execution.

### 2. Pluggable `LockfileAnalyzer` & `ActionKey` Integration

- **`dvalin_forge::lockfile::LockfileAnalyzer`:**
  - `fn kind(&self) -> LockfileKind;`
  - `fn analyze_importers(&self, bytes: &[u8]) -> std::result::Result<LockfileDigestMap, LockfileError>;`
  - Built-in analyzers cover `pnpm` (`v6` & `v9` via a bounded, pure-Rust YAML subset parser), `cargo` (`v3` & `v4` via `toml`), `npm` (`v2` & `v3` via `serde_json`), `uv` (`v1` via `toml`), and `generic` (`BLAKE3` whole-file digest).
  - `AffectedPruner` compares per-importer digests when blobs are available and falls closed to invalidating all lockfile-bound targets on parse errors, unsupported versions, missing importers, or blob-less `prune_paths`/`prune_deltas` calls.
- **`ActionKeyInput` (`dvalin_forge::action_cache`):**
  - Add optional `importer_dep_digest: Option<BlobId>` and `env_layer_keys: Vec<(String, BlobId)>` fields (defaulting to `None` / empty `Vec`), hashed canonically into `ActionKey::compute` so unaffected targets preserve identical `ActionKey` digests across lockfile bumps.

### 3. Shared Trust-Tiered `EnvLayerCache` (`dvalin-workspace`, `dvalin-forge`)

- **`dvalin_workspace::validate_dir_symlink_containment`:** Iteratively resolves every symlink chain (`MAX_SYMLINK_HOPS = 32`) inside captured/hydrated directories relative to the workspace root, allowing legitimate internal relative symlinks (e.g., `node_modules/.pnpm/...`) while rejecting any workspace escape or cycle.
- **`dvalin_forge::env_layer::EnvLayerCache`:**
  - Computes deterministic `EnvLayerKey` (`BLAKE3` over layer name, matched key files, install command, host `(os, arch, abi)`, toolchain digest, mount paths, mode, and ceiling-filtered env).
  - Partitions storage under `<cache_dir>/env-layers/{main,pr}/`: `Main` reads/writes `main/`; `PullRequest` checks `pr/` then read-only `main/` and writes only to `pr/`.
  - Uses single-flight per-key build locking, operator `env_ceiling_allowlist` + `is_dangerous_env_key` enforcement, read-only staged storage (`mode & !0o222`), native `clone_dir_cow` hydration, RAII leases, and bounded LRU disk quota eviction (`max_env_layer_bytes`).

### 4. Acyclic Crate DAG Update for `dvalind` Git CLI

- Allow `dvalin-server -> dvalin-git-bridge` in [`tests/architecture_dag.rs`](../../tests/architecture_dag.rs) and [`AGENTS.md`](../../AGENTS.md) so `dvalind import-git` and `dvalind mirror-git` share daemon SQLite initialization, `LocalNvmeCas`, and persistent `audit_log` recording (`admin.git_import`, `admin.git_mirror`).
- `dvalin-git-bridge` remains a leaf above `dvalin-core`, `dvalin-cas`, and `dvalin-store`, keeping the workspace graph strictly acyclic and `dvalin-core` completely free of I/O/runtime crates.

## Consequences

### Positive
- Single-package dependency bumps in multi-package JS, Rust, or Python monorepos invalidate only affected importers and their downstream dependents while preserving unaffected `ActionKey` cache hits.
- Ephemeral CoW worker workspaces hydrate large dependency directories in milliseconds via host CoW clones without cross-PR cache poisoning or host-credential leakage.
- Operators gain first-class `dvalind import-git --delta` and `dvalind mirror-git` CLI commands with audit trails and fast parent-tree reuse.

### Negative / Trade-offs
- Lockfile schema changes or unsupported lockfile versions trigger fail-closed invalidation of all bound targets for that lockfile until an analyzer supports the new format.
- Custom or untrusted host dependency installers in PRs populate `env-layers/pr/` separately from `env-layers/main/`, increasing PR disk usage under the bounded LRU quota in exchange for cache isolation.

## Verification & Compatibility

- Verified mechanically via `just check` (`fmt-check`, `clippy --all-targets --all-features -- -D warnings`, `cargo deny check`, `cargo nextest run --workspace`, doc-tests, and `architecture_dag`).
- Dedicated regression tests validate all four ecosystem lockfile analyzers (`pnpm`, `cargo`, `npm`, `uv`), fail-closed fallback, `EnvLayerCache` single-flight + PR isolation + symlink containment + LRU quota, `dvalind` Git CLI round-trips + delta vs `--full-tree` parity, and a `cargo-fuzz` lockfile analyzer harness.
