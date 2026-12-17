# Migrating to The Forge (`dvalin.toml` Guide)

**The Forge** (`dvalin-forge`) is Dvalin's VCS-native, Merkle-cached CI engine. Instead of re-running coarse shell scripts on cloned Git repositories in external cloud VMs, The Forge schedules builds and tests directly over canonical `BLAKE3` Merkle trees, prunes unaffected targets in microseconds, caches deterministic outputs in CAS, and executes jobs in ephemeral Copy-on-Write (CoW) workspaces on `dvalin-worker`.

---

## 1. Authoring `dvalin.toml`

Place a `dvalin.toml` manifest at the root of your repository (or specify a custom repository-relative path under `[forge].config_path`).

### Complete Annotated Example

```toml
[forge]
# Optional repository-wide toolchain digest mixed into every target's ActionKey.
# Omit to use Forge's deterministic built-in fallback digest.
toolchain_hash = "rust-1.100.0-aarch64-v1"

# Optional fallback timeout (in seconds) when a target omits `timeout_secs`.
# Must be > 0. If omitted, SandboxConfig defaults to 60 seconds.
default_timeout_secs = 120

# Optional path monitored by AffectedPruner for full-graph invalidation.
# Defaults to "dvalin.toml".
config_path = "dvalin.toml"

[targets.fmt]
tier = "fast"
sources = ["**/*.rs", "rustfmt.toml", "Cargo.toml"]
command = ["cargo", "fmt", "--all", "--", "--check"]
env_allowlist = ["PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME"]
timeout_secs = 30

[targets.core-unit]
tier = "fast"
sources = ["crates/dvalin-core/**/*.rs", "crates/dvalin-core/Cargo.toml"]
deps = ["fmt"]
command = ["cargo", "nextest", "run", "-p", "dvalin-core"]
env_allowlist = ["PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME"]

[targets.server-integration]
tier = "heavy"
sources = ["crates/dvalin-server/**/*.rs", "crates/dvalin-server/Cargo.toml"]
deps = ["core-unit"]
toolchain_hash = "rust-1.100.0-integration-v1"
command = ["cargo", "nextest", "run", "-p", "dvalin-server"]
env_allowlist = ["PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME", "RUST_LOG"]
outputs = ["target/junit/server.xml", "dist/bin/dvalind"]
timeout_secs = 300
```

> [!TIP]
> Targets may also be declared as an array of tables (`[[targets]]` with `name = "..."`), which produces an identical `TargetGraph` and topological order regardless of declaration order.

### Schema Reference (`ForgeMetadata` & `TargetConfig`)

#### `[forge]` Section

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `toolchain_hash` | `string` | No | Default toolchain identifier applied to targets omitting `toolchain_hash` (must not be blank). |
| `default_timeout_secs` | `integer` (`u64 > 0`) | No | Default timeout in seconds when a target omits `timeout_secs`. |
| `config_path` | `string` | No | Canonical repo-relative manifest path monitored for full-graph invalidation (defaults to `"dvalin.toml"`). |

#### `[targets.<name>]` Section

Target names (`<name>`) must be `1..=128` ASCII bytes from `[A-Za-z0-9._:-]`, must not start with `.` or `-`, and must not contain `..`.

| Key | Type | Default / Required | Description |
| --- | --- | --- | --- |
| `tier` | `"fast"` \| `"heavy"` | `"fast"` | Scheduling tier (`fast` gates pre-land submissions; `heavy` runs in batched post-land verification). Case-insensitive aliases (`Fast`, `Heavy`) are accepted. |
| `sources` | `string[]` | `[]` | Glob patterns (`globset` with `literal_separator = true`) matching repo paths that invalidate this target. Leading `./` is normalized cleanly. |
| `deps` | `string[]` | `[]` | Upstream target names that must run before this target and whose transitive input digests feed this target's cache key. Cycles are rejected. |
| `toolchain_hash` | `string` | `[forge].toolchain_hash` | Target-specific toolchain digest overriding `[forge].toolchain_hash`. |
| `command` | `string[]` | **Required (non-empty)** | Command `argv` vector executed directly via `SandboxRunner` (no implicit shell; use `["/bin/sh", "-c", "..."]` if shell features are required). |
| `env_allowlist` | `string[]` | `[]` | Host environment variable names forwarded into the sandbox and hashed into `ActionKey`. All other host env vars are cleared (`env_clear()`). |
| `outputs` | `string[]` | `[]` | Declared workspace-relative artifact paths or globs captured into CAS and hydrated on `ActionCache` hits. Must stay strictly inside the workspace. |
| `timeout_secs` | `integer` (`u64 > 0`) | `[forge].default_timeout_secs` or `60s` | Per-target wall-clock execution limit before process-group `SIGKILL`. |
| `lockfile` | `table` (`[targets.<name>.lockfile]`) | None | Optional lockfile importer binding (`name` + `importer`) enabling per-package dependency pruning. |
| `env_layers` | `string[]` | `[]` | Declared `[env_layers.<layer>]` names hydrated into the job workspace via CoW before `command` runs. |

### Validating `dvalin.toml` Locally

Validate syntax, target names, dependency acyclicity, and glob compilation in under a second with `dvalin-worker`:

```sh
dvalin-worker --config dvalin.toml --once --json
```

---

## 2. Migrating from Traditional CI Pipelines

### Concept Mapping

| Traditional CI (GitHub Actions / GitLab / Jenkins) | Dvalin Forge | Why It Changes |
| --- | --- | --- |
| Monolithic YAML jobs per branch/PR | Acyclic `[targets.<name>]` DAG in `dvalin.toml` | `AffectedPruner` computes minimal transitive rebuild sets per target |
| Hand-maintained `git diff` / `paths-filter` bash scripts | Precompiled `SourceGlobIndex` + Merkle subtree diff (`prune_trees`) | Unchanged directories are skipped in `O(1)` without enumerating files |
| Coarse tar/restore cache keyed on lockfiles | `ActionKey` (`BLAKE3` over inputs, deps, toolchain, command, `env_allowlist`) | Exact cache keys prevent stale hits while sharing builds across branches/agents |
| Fresh `git clone` per job container | Shared `ProjectionCache` + instant CoW workspace (`clonefile` / `FICLONE` / `OverlayFS`) | Ephemeral worker checkouts materialize in milliseconds with shared blocks |
| Linear PR merge queue blocking every commit on slow tests | `OptimisticLandPipeline` (`Fast` pre-land gate + batched `Heavy` flush + auto-bisect) | High merge throughput without sacrificing post-merge verification |

### Migration Example

**Before (traditional CI YAML):**

```yaml
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
      - run: cargo fmt --all -- --check
      - run: cargo test --workspace
```

**After (`dvalin.toml`):**

Split fast checks (`tier = "fast"`) from expensive suites (`tier = "heavy"`), scope `sources` per crate/package, list transitive crate dependencies in `deps`, and explicitly declare `env_allowlist`:

```toml
[forge]
toolchain_hash = "rust-1.100.0"
default_timeout_secs = 120

[targets.fmt]
tier = "fast"
sources = ["**/*.rs", "rustfmt.toml"]
command = ["cargo", "fmt", "--all", "--", "--check"]
env_allowlist = ["PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME"]

[targets.core-fast]
tier = "fast"
sources = ["crates/core/**/*.rs", "crates/core/Cargo.toml"]
deps = ["fmt"]
command = ["cargo", "nextest", "run", "-p", "core"]
env_allowlist = ["PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME"]

[targets.e2e-heavy]
tier = "heavy"
sources = ["crates/server/**/*.rs", "crates/cli/**/*.rs"]
deps = ["core-fast"]
command = ["cargo", "nextest", "run", "-p", "e2e-tests"]
env_allowlist = ["PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME"]
timeout_secs = 300
```

### Common Migration Pitfalls

1. **Cleared Environment (`env_clear()`):** `SandboxRunner` clears all inherited environment variables (`PATH`, `HOME`, `USER`, secrets). Include required toolchain variables such as `PATH`, `HOME`, `CARGO_HOME`, and `RUSTUP_HOME` in `env_allowlist`, or invoke absolute binary paths.
2. **Glob Separator Semantics:** Globs are compiled with `literal_separator = true`. Use `docs/**/*.md` to match nested files (`docs/adr/0001.md`); `docs/*.md` matches only immediate children (`docs/guide.md`).
3. **Output Containment:** `outputs` patterns must be strictly workspace-relative (no leading `/`, `./`, `..`, backslashes, or symlinks escaping the workspace).
4. **Manifest Changes Invalidate All Targets:** Editing `dvalin.toml` (or `[forge].config_path`) sets `PrunePlan.config_changed = true` and schedules all targets cleanly so target graph edits are always verified.

---

## 3. Optimistic Batching, Flaky Retries, Auto-Bisect & Compensating Reverts

`dvalin-forge::queue` (`OptimisticLandPipeline`) and `dvalin-forge::bisect` (`BisectEngine`) decouple pre-land velocity from heavy test execution:

```text
Candidate Commit ─▶ AffectedPruner (Fast) ─▶ ActionCache / WarmWorkerPool
                          │
            ┌─────────────┴─────────────┐
            ▼                           ▼
   RejectedFastGate            OptimisticallyLanded
  (head unchanged)            (queued in pending_batch)
                                        │
                          pending_len >= batch_size (default 10)
                                        ▼
                            flush_heavy_batch()
                      AffectedPruner (Heavy over batch delta)
                                        │
               ┌────────────────────────┼────────────────────────┐
               ▼                        ▼                        ▼
        Passed / Cache Hit       FlakyRecovered          Persistent Failure
      (advance confirmed_tree) (<= max_flaky_retries)            │
                                                                 ▼
                                                      BisectEngine::bisect()
                                                      O(log N) binary search
                                                      with ActionCache reuse
                                                                 │
                                                                 ▼
                                                    RevertPlan::from_batch()
                                                  3-way merge_trees() excises
                                                  culprit, preserves commits
                                                   [culprit_index + 1 ..]
```

### Key Configuration (`OptimisticQueueConfig`)

- `batch_size`: Number of optimistically landed commits per `Heavy` batch flush (`DEFAULT_OPTIMISTIC_BATCH_SIZE = 10`).
- `max_flaky_retries`: Maximum fresh retries (bypassing `ActionCache`) for failing `Heavy` targets (`DEFAULT_MAX_FLAKY_RETRIES = 2`).
- `max_fast_retries`: Optional retries for `Fast` pre-land gate targets (defaults to `0`).
- `default_env` / `default_timeout`: Baseline worker environment overrides and fallback execution timeout.
- `config_path`: Optional override for the Forge manifest path monitored by `AffectedPruner`.

### How Compensating Reverts Preserve Clean Commits

When a `Heavy` batch fails persistently after `max_flaky_retries`:

1. `BisectEngine::bisect` binary-searches `pending_batch` in `O(log N)` probes. Probes reuse `ActionCache` entries for unchanged targets across commits.
2. `RevertPlan::from_batch` configures a deterministic 3-way `merge_trees` operation:
   - `base` = `culprit.tree_id`
   - `ours` = `batch_head_tree` (contains the culprit plus all subsequent commits)
   - `theirs` = `culprit.parent_tree` (state immediately prior to the culprit)
3. If `merge_trees` succeeds cleanly (`RevertOutcome::Applied`), the culprit's changes are excised while `commits[culprit_index + 1..]` remain intact, `revert_tree` is persisted to CAS, and `Heavy` targets are re-verified on `revert_tree` before advancing `confirmed_tree`.
4. If later commits conflict with reverting the culprit (`RevertOutcome::Conflict`), `confirmed_tree` stays safely anchored at `base_tree` and structured `TreeMergeConflict` records are returned for operator or hook resolution.

---

## 4. Integrating Model-Agnostic AI Agent Hooks

`HookDispatcher` (`dvalin-forge::hooks`) integrates external conflict-resolution and CI failure-triage tools/agents without coupling The Forge to any specific LLM provider.

### Transports

1. **CLI Subprocess (`HookTransport::CliSubprocess`):**
   - Runs inside `SandboxRunner` (`env_clear()`, `Stdio::null()`).
   - Writes the JSON payload (`schema_version = 1`) to a private `0o600` temporary file exposed via `DVALIN_HOOK_PAYLOAD_FILE` and substituted for `{payload_file}` in `args`.
   - Removes the temporary file automatically via `TempPayloadGuard` when the attempt ends.
2. **HTTP Webhook (`HookTransport::HttpWebhook`):**
   - Sends `POST` requests with `Content-Type: application/json`, `x-dvalin-hook-kind: conflict_resolution | failure_triage`, and optional `Authorization: Bearer <token>`.
   - Enforces `HookPolicy` timeouts (`DEFAULT_HOOK_TIMEOUT = 30s`), bounded retries (`DEFAULT_HOOK_MAX_RETRIES = 2`, `DEFAULT_HOOK_RETRY_BACKOFF = 200ms` exponential up to 30s on `5xx`, transport errors, timeouts, or configured `retryable_http_statuses`), and bounded streaming response reads (`DEFAULT_MAX_HOOK_RESPONSE_BYTES = 1 MiB`).

### Wire Contracts (`HOOK_SCHEMA_VERSION = 1`)

#### 1. Conflict Resolution Hook (`conflict_resolution`)

**Request Payload (`ConflictHookPayload`):**

```json
{
  "schema_version": 1,
  "hook_kind": "conflict_resolution",
  "repo_id": "dvalin",
  "target_ref": "refs/heads/main",
  "changeset_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "conflicted_paths": ["crates/demo/src/lib.rs"],
  "conflict_diffs": [
    {
      "path": "crates/demo/src/lib.rs",
      "hunks": [
        {
          "base_start_line": 1,
          "base_lines": ["pub fn merged() -> u32 { 0 }"],
          "ours_lines": ["pub fn merged() -> u32 { 20 }"],
          "theirs_lines": ["pub fn merged() -> u32 { 22 }"]
        }
      ],
      "conflict_markers": "<<<<<<< ours\n..."
    }
  ],
  "capability_scope": {
    "repo": "dvalin",
    "path_prefixes": ["crates/demo/src/lib.rs"],
    "permissions": ["read", "write"]
  }
}
```

**Response Payload (`ConflictHookResponse`):**

Return `decision.kind = "propose_patches"` (or `"fallback_reject"` with `reason`):

```json
{
  "schema_version": 1,
  "decision": {
    "kind": "propose_patches",
    "patches": [
      {
        "path": "crates/demo/src/lib.rs",
        "new_content": "pub fn merged() -> u32 { 42 }\n"
      }
    ],
    "summary": "combined both feature additions"
  }
}
```

#### 2. Failure Triage Hook (`failure_triage`)

**Request Payload (`FailureTriageHookPayload`):**

```json
{
  "schema_version": 1,
  "hook_kind": "failure_triage",
  "repo_id": "dvalin",
  "changeset_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "target_name": "server-integration",
  "exit_code": 101,
  "stdout_excerpt": "running 12 tests...",
  "stderr_excerpt": "connection reset by peer",
  "attempt": 1,
  "capability_scope": {
    "repo": "dvalin",
    "path_prefixes": ["crates/dvalin-server"],
    "permissions": ["read"]
  }
}
```

**Response Payload (`FailureTriageHookResponse`):**

Supported `disposition.kind` values:
- `"retry_target"` (`reason`, optional `backoff_ms`)
- `"bisect_and_revert"` (`reason`)
- `"propose_fix_patches"` (`patches`, `summary` — strictly requires `Permission::Write` in `capability_scope`)
- `"escalate_human"` (`summary`)

```json
{
  "schema_version": 1,
  "disposition": {
    "kind": "retry_target",
    "reason": "transient socket reset in integration harness",
    "backoff_ms": 500
  }
}
```

### Capability Enforcement & Fail-Safe Fallback

Before any hook response is accepted (`HookOutcome::Resolved`), `HookDispatcher` validates:

1. `schema_version == 1` and non-empty, non-duplicate `CanonicalPath` targets.
2. `payload.capability_scope.allows(&payload.repo_id, Permission::Write, Some(&patch.path))` for every proposed patch.
3. Under `HookPolicy::strict_capability_check = true` (enabled by default), conflict-resolution patches must target `payload.conflicted_paths` unless explicitly listed in `payload.capability_scope.path_prefixes`.

Any capability violation, malformed JSON response, oversized body, or timeout automatically downgrades to `HookOutcome::Fallback` (`FallbackDisposition::Reject` for conflicts, `FallbackDisposition::Escalate` for triage).

---

## 5. Lockfile-Aware Monorepo Pruning & Shared Environment Layers

Monorepo repositories with shared root lockfiles (`pnpm-lock.yaml`, `Cargo.lock`, `package-lock.json`, `uv.lock`) and large installed dependency trees (`node_modules`, `.venv`) can opt into fine-grained importer pruning and Copy-on-Write environment layers in `dvalin.toml`.

### Lockfile Pruning (`[forge.lockfiles.<alias>]` & `[targets.<name>.lockfile]`)

Declare one or more repository lockfiles under `[forge.lockfiles.<alias>]` and bind individual targets to their resolved importer or workspace crate via `[targets.<name>.lockfile]`:

```toml
[forge.lockfiles.pnpm]
kind = "pnpm"
path = "pnpm-lock.yaml"
max_bytes = 67108864 # optional; defaults to 64 MiB

[targets.web]
tier = "fast"
sources = ["packages/web/src/**/*.ts", "packages/web/package.json"]
command = ["pnpm", "--filter", "web", "test"]

[targets.web.lockfile]
name = "pnpm"
importer = "packages/web"
```

#### `[forge.lockfiles.<alias>]` Keys

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `kind` | `"pnpm"` \| `"cargo"` \| `"npm"` \| `"uv"` \| `"generic"` | **Yes** | Built-in lockfile analyzer format (`pnpm` v6/v9, `cargo` v3/v4, `npm` v2/v3, `uv` v1, or `generic` whole-file `BLAKE3`). |
| `path` | `string` | **Yes** | Canonical repo-relative lockfile path (duplicate paths across aliases are rejected). |
| `max_bytes` | `integer` (`usize > 0`) | No | Maximum uncompressed lockfile payload accepted by the analyzer (defaults to `64 MiB`). |

#### `[targets.<name>.lockfile]` Keys

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `name` | `string` | **Yes** | Lockfile alias declared under `[forge.lockfiles.<alias>]`. |
| `importer` | `string` | **Yes** | Package importer path (e.g., `"."` or `"packages/web"` for `pnpm`/`npm`) or workspace member/crate name (for `cargo`/`uv`). Leading `./` and trailing `/` are normalized. |

#### Fail-Closed Fallback Guarantee

When lockfile blobs are available during Merkle pruning (`AffectedPruner::prune_trees_with_blobs`), Dvalin computes per-importer transitive dependency subgraph digests and mixes them into each bound target's `ActionKey` (`importer_dep_digest`). Editing a single package's dependency in a shared lockfile invalidates **only** targets whose importer subgraph changed (plus their downstream `deps` dependents) while preserving cache hits for unaffected packages.

Every analyzer fails closed rather than risking a false cache hit:
- Parse errors, unsupported lockfile schema versions (outside `pnpm` v6/v9, `cargo` v3/v4, `npm` v2/v3, `uv` v1), missing `importer` entries, `max_bytes` overflows, or blob-less `prune_paths`/`prune_deltas` invocations automatically fall back to invalidating all targets bound to that lockfile.
- Use `kind = "generic"` when an ecosystem lockfile should trigger whole-file `BLAKE3` invalidation without importer graph parsing.

---

### Shared CoW Environment Layers (`[env_layers.<name>]` & `env_layers`)

Declare reusable dependency installation layers under `[env_layers.<name>]` and attach them to targets via `env_layers`:

```toml
[env_layers.js-deps]
key_files = ["pnpm-lock.yaml", "package.json", "packages/*/package.json"]
install_command = ["pnpm", "install", "--frozen-lockfile"]
mount_paths = ["node_modules", "packages/*/node_modules"]
mode = "cow" # "cow" (default) or "readonly"
env_allowlist = ["PATH", "HOME"]
timeout_secs = 300

[targets.web-lint]
tier = "fast"
sources = ["packages/web/src/**/*.ts"]
command = ["pnpm", "--filter", "web", "lint"]
env_layers = ["js-deps"]
env_allowlist = ["PATH", "HOME"]
```

#### `[env_layers.<name>]` Keys

| Key | Type | Default / Required | Description |
| --- | --- | --- | --- |
| `key_files` | `string[]` | **Required (non-empty)** | Repo-relative glob patterns (`literal_separator = true`) whose matching file contents hash into `EnvLayerKey`. |
| `install_command` | `string[]` | **Required (non-empty)** | Command `argv` vector executed in an isolated sandbox checkout to populate `mount_paths`. |
| `mount_paths` | `string[]` | **Required (non-empty)** | Repo-relative directories or workspace globs (`"node_modules"`, `".venv"`, `"packages/*/node_modules"`) captured and CoW-hydrated. Must not be `.` or contain `..`. |
| `mode` | `"cow"` \| `"readonly"` | `"cow"` | Hydration mode inside job workspaces (`cow` gives writable CoW directories; `readonly` marks mounted directories read-only `0o555`). |
| `env_allowlist` | `string[]` | `[]` | Host environment variable names forwarded during layer installation (strictly intersected with the worker's `--env-ceiling` and stripped of ambient secrets). |
| `timeout_secs` | `integer` (`u64 > 0`) | `[forge].default_timeout_secs` | Installation timeout override in seconds. |
| `toolchain_hash` | `string` | `[forge].toolchain_hash` | Toolchain digest override mixed into `EnvLayerKey`. |

#### Security, Isolation & Disk Quota (`EnvLayerCache`)

- **Trust-tier isolation (`main` vs `pr`):** Cached layers are partitioned under `<cache_dir>/env-layers/{main,pr}/`. Trusted `main` runs read and populate `main/`; untrusted `pr` runs read `pr/` (and may hydrate read-only from `main/`) while writing new builds exclusively to `pr/`, preventing PR jobs from poisoning `main` caches.
- **Symlink containment:** Captured and hydrated `mount_paths` are checked iteratively (`MAX_SYMLINK_HOPS = 32`), permitting valid intra-workspace relative links (such as `node_modules/.pnpm/...`) while rejecting workspace escapes or symlink cycles.
- **Single-flight, CoW hydration & LRU disk quota:** Concurrent misses on the same `EnvLayerKey` share one install via single-flight locking, staged cache entries are marked immutable (`mode & !0o222`), jobs hydrate via native Copy-on-Write clones (`clonefile` / `FICLONE` / `OverlayFS`) guarded by RAII leases, and unleased entries are bounded by an LRU disk quota (`DEFAULT_MAX_ENV_LAYER_BYTES = 16 GiB`).
