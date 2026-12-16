# Dvalin Benchmarks & Reproducibility Specification

Dvalin ships a zero-cost, 100% local benchmark harness in [benches/run_benchmarks.sh](../benches/run_benchmarks.sh) covering Copy-on-Write workspace materialization, `O(edited)` status scanning, Forge Merkle graph pruning, Action Cache artifact hydration, and multi-agent chaos throughput (`dvalin-sim`).

> [!NOTE]
> Results below were captured directly from `./benches/run_benchmarks.sh --profile release` and `just sim` on commit `583056e` on `main`. Every reported figure comes verbatim from recorded benchmark artifacts and tool output.

---

## 1. Running the Benchmark Suite

Execute the full suite in `--release` mode from the repository root:

```sh
./benches/run_benchmarks.sh
```

Options:
- `--profile release|debug` — selects the Cargo build profile (default: `release`)
- `--out-dir <path>` — sets the output artifact directory (default: `target/bench-results`)

The script saves raw stdout logs and deterministic `SimReport` JSON payloads (`cow-10k.log`, `forge-prune-100x102.log`, `forge-action-cache.log`, `sim-50.json`, `sim-100.json`) for inspection and regression tracking.

---

## 2. Environment & Hardware Capture Template

Record this metadata alongside every published measurement:

| Field | Value |
| --- | --- |
| **Git Commit SHA** | `583056e` |
| **Cargo Profile** | `release` (`just sim` also captured in `dev`) |
| **Host OS / Kernel** | `Darwin 27.2.0 arm64` |
| **CPU Model & Logical Cores** | `Apple M2 Max` (`12` logical cores) |
| **RAM** | `96 GiB` (`103,079,215,104` bytes) |
| **Disk / Filesystem & CoW Backend** | macOS APFS (`MacOsClonefile`) |
| **Rust Toolchain (`rustc --version`)** | `rustc 1.100.1 (20ddd0171 2026-11-25)` |

---

## 3. Individual Benchmark Specifications

### A. 10,000-File CoW Materialization & `O(edited)` Status (`dvalin-workspace`)

- **Command:**
  ```sh
  cargo test --release -p dvalin-workspace --test cow_workspace \
    benchmark_10000_files_materialize_and_status -- --nocapture
  ```
- **Workload (`crates/dvalin-workspace/tests/cow_workspace.rs`):**
  1. Generates a synthetic Merkle tree of 100 directories x 100 files (`10,000` files) and warms `ProjectionCache` once.
  2. Measures `LocalWorkspaceProvider::materialize()` for a fresh workspace (`[bench-10k] materialize() elapsed = ... ms`).
  3. Mutates `5` files across distinct subdirectories and measures `LocalWorkspaceProvider::status()` (`[bench-10k] status() elapsed = ... ms`).
- **Enforced Test Budgets:** `materialize() < 200.0 ms`, `status() < 20.0 ms`, exact `5` `DirtyEntryKind::Modified` entries detected.

### B. 100-Target / 10,200-File Forge Merkle Pruning (`dvalin-forge`)

- **Command:**
  ```sh
  cargo test --release -p dvalin-forge --test graph_prune \
    scale_benchmark_100_targets_10000_files_prunes_under_10ms -- --nocapture
  ```
- **Workload (`crates/dvalin-forge/tests/graph_prune.rs`):**
  1. Constructs 100 targets arranged as 10 independent 10-node dependency chains (alternating `Fast` / `Heavy`) over `10,200` total source leaves (`102` files per package).
  2. Mutates `1` file in `pkg_042` (`packages/pkg_042/src/mod_007.rs`).
  3. Measures both `AffectedPruner::prune_snapshots` (Merkle subtree diff) and `AffectedPruner::prune_paths`.
- **Enforced Test Budgets:** `merkle_prune < 10,000 us` (`10 ms`), `path_prune < 10,000 us` (`10 ms`), `subtrees_skipped >= 99`, exact transitive closure `pkg_042..pkg_049` (`8` affected targets, `92` pruned).

### C. Action Cache Hit & CAS Artifact Hydration (`dvalin-forge`)

- **Command:**
  ```sh
  cargo test --release -p dvalin-forge --test action_cache \
    end_to_end_cow_workspace_cache_hit_and_artifact_hydration -- --nocapture
  ```
- **Workload (`crates/dvalin-forge/tests/action_cache.rs`):**
  1. Executes a build step in CoW workspace `ws-run-1`, records `stdout`, `stderr`, executable permissions (`0o755`), regular files (`0o644`), and relative symlinks into `ActionCache` + `LocalNvmeCas`.
  2. Materializes a clean second CoW workspace `ws-run-2` with differing non-allowlisted host environment variables (`PATH`, `HOME`, `USER`).
  3. Verifies a 100% deterministic `ActionKey` cache hit (`0` command re-executions) and hydrates cached artifacts safely into `ws-run-2`.

### D. Multi-Agent Chaos & Load Simulation (`dvalin-sim`)

- **50-Agent Command:**
  ```sh
  cargo run --release -p dvalin-sim --bin dvalin-sim -- \
    --agents 50 --rounds 3 --seed 42 --conflict-rate 0.15 --files 200 --json
  ```
- **100-Agent Command:**
  ```sh
  cargo run --release -p dvalin-sim --bin dvalin-sim -- \
    --agents 100 --rounds 3 --seed 42 --conflict-rate 0.15 --files 200 --json
  ```
- **Workload (`crates/dvalin-sim/src/runner.rs`):**
  - Boots a live `dvalind` HTTP/2 server (`ServerHandle::spawn`) backed by `LocalNvmeCas` and `SqliteMetadataStore`.
  - Runs `50` or `100` concurrent simulated agents (`3` rounds each, `15%` forced 3-way conflict storms, sparse CoW checkouts, checkout-free server queries, and mid-run client/provider restarts).
  - Enforces `lost_commits == 0` and `merkle_root_verified == true` across `refs/heads/main`. (`hundred_agent_chaos_simulation_preserves_zero_lost_commits_and_merkle_integrity` additionally asserts `cas_hit_rate > 0.99` and `workspace_setup_latency.p95_ms < 200.0`.)

---

## 4. Measured Results (`main` @ `583056e`, `--release`)

| Benchmark Suite | Key Metric | Target / Assertion | Measured Result (`583056e`, `release`) |
| --- | --- | --- | --- |
| `cow_workspace` (10k files) | `materialize()` elapsed | `< 200.0 ms` | **`185.69 ms`** (`MacOsClonefile`) |
| `cow_workspace` (10k files, 5 edited) | `status()` elapsed | `< 20.0 ms` | **`14.80 ms`** (`dirty_count=5`) |
| `graph_prune` (100 targets, 10,200 files) | `merkle_prune` latency / `subtrees_skipped` | `< 10 ms` / `>= 99` skipped | **`72 us` (`0.072 ms`)** / **`99` skipped** |
| `graph_prune` (100 targets, 10,200 files) | `path_prune` latency | `< 10 ms` | **`2 us` (`0.002 ms`)** |
| `action_cache` | Re-execution count on cache hit | `0` re-executions (`100%` hit) | **`0` re-executions** (`100%` hit, `0.15 s` total test) |
| `dvalin-sim` (50 agents, seed 42) | `merges_per_sec` | — | **`10.51 merges/sec`** (`1252` ops in `14,274.52 ms`; `150` lands, `23` conflicts) |
| `dvalin-sim` (50 agents, seed 42) | `workspace_setup_latency` (min / p50 / p95 / max ms) | — | **`1.72` / `30.74` / `189.08` / `656.84 ms`** (`150` setups) |
| `dvalin-sim` (50 agents, seed 42) | `cas_hit_rate` | `> 0.99` | **`100.00%`** (`40,665` hits, `0` misses, `600` checkout-free queries) |
| `dvalin-sim` (50 agents, seed 42) | `lost_commits` / `merkle_root_verified` | `0` / `true` | **`0` / `true`** |
| `dvalin-sim` (100 agents, seed 42) | `merges_per_sec` | — | **`11.51 merges/sec`** (`2516` ops in `26,075.09 ms`; `300` lands, `50` conflicts) |
| `dvalin-sim` (100 agents, seed 42) | `workspace_setup_latency` (min / p50 / p95 / max ms) | `p95 < 200.0 ms` | **`1.63` / `16.88` / `76.74` / `842.02 ms`** (`300` setups) |
| `dvalin-sim` (100 agents, seed 42) | `cas_hit_rate` | `> 0.99` | **`100.00%`** (`106,329` hits, `0` misses, `1,200` checkout-free queries) |
| `dvalin-sim` (100 agents, seed 42) | `lost_commits` / `merkle_root_verified` | `0` / `true` | **`0` / `true`** |

> [!TIP]
> Reference `dev`-profile baseline via `just sim` (50 agents, seed `42`): `1252` ops, `150` lands (`9.25 merges/sec`), `min=1.80 ms` / `p50=6.61 ms` / `p95=203.62 ms`, `45,093` CAS hits / `0` misses (`100.0000%`), `lost_commits=0`, `merkle_root_verified=true`, `16,213.44 ms` elapsed.

---

## 5. Qualitative Baseline Comparison

| Operation | Traditional File-Copy VCS & Scripted CI | Dvalin Architecture | Asymptotic Improvement |
| --- | --- | --- | --- |
| Workspace checkout (`N` files) | Copies `O(N)` file bytes per agent or worktree | Shared `ProjectionCache` + CoW directory clone (`clonefile` / `FICLONE` / `OverlayFS`) | `O(N)` byte copy -> `O(1)` directory clone (or `O(sparse)` filtered tree) |
| Dirty working-tree scan | `O(N)` stat + hash walk across repo | `DirtyJournal` / `OverlayFS` `upperdir` / stat-only `BaselineIndex` diff | Hashes `O(edited)` files instead of `O(N)` |
| Server file/tree/diff/blame query | Requires local checkout or external index service | Direct HTTP/2 `POST /v1/query/*` against `LocalNvmeCas` + `SQLite` `changeset_paths` | `0` local checkout bytes; `O(changed subtrees)` diffs |
| CI affected target selection | Runs full suite or `O(N)` path scripts | `AffectedPruner::prune_trees` + `SourceGlobIndex` | `O(changed subtrees)` skips identical Merkle directories in `O(1)` |
| Multi-commit regression triage | Manual `git bisect` across cold checkouts | `BisectEngine` (`O(log N)` probes) + `ActionCache` + 3-way compensating revert | `O(log N)` probes skipping cached unchanged targets |
