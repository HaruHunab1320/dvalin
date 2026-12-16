# Dvalin Architecture

Dvalin unifies source control, instant Copy-on-Write (CoW) workspaces, and VCS-native Merkle-cached CI (**The Forge**) around an immutable **BLAKE3 Content-Addressed Store (CAS)** and an authoritative `HTTP/2 + rustls` server (`dvalind`).

All components run 100% locally on macOS and Linux with zero cloud dependencies (`$0` cloud cost) and compile under workspace-wide `unsafe_code = "forbid"`, `clippy::pedantic`, and pure-Rust cryptography (`blake3`, `ed25519-dalek`, `rustls`, `ring`).

---

## 1. Acyclic 10-Crate Workspace Topology

To enable concurrent development across independent lanes and prevent circular coupling, workspace dependencies follow a strict Directed Acyclic Graph (DAG) mechanically enforced at test time by [tests/architecture_dag.rs](../tests/architecture_dag.rs) (`just boundary`):

```mermaid
flowchart TD
    core["dvalin-core<br/>(Pure Domain, Merkle, Diff/Merge, Traits)"]
    proto["dvalin-proto<br/>(v1 Wire Schemas, Tokens, CLI Envelopes)"]
    cas["dvalin-cas<br/>(NVMe Sharded BLAKE3+zstd CAS & ColdStore)"]
    store["dvalin-store<br/>(SQLite WAL MetadataStore & Audit Log)"]
    ws["dvalin-workspace<br/>(CoW Materializer & O(edited) Status)"]
    server["dvalin-server / dvalind<br/>(HTTP/2 + rustls Daemon, RBAC, VCS Ops)"]
    cli["dvalin-cli / dvalin<br/>(Human + --json / --ndjson Client)"]
    forge["dvalin-forge / dvalin-worker<br/>(Target Graph, Action Cache, Bisect, Hooks)"]
    git["dvalin-git-bridge<br/>(Bidirectional Git Import & Mirror)"]
    sim["dvalin-sim<br/>(Chaos & Multi-Agent Load Simulator)"]

    proto --> core
    cas --> core
    store --> core
    ws --> core

    server --> core
    server --> proto
    server --> cas
    server --> store

    cli --> core
    cli --> proto
    cli --> cas
    cli --> ws

    forge --> core
    forge --> proto
    forge --> cas
    forge --> store
    forge --> ws

    git --> core
    git --> cas
    git --> store

    sim --> core
    sim --> proto
    sim --> cas
    sim --> store
    sim --> ws
    sim --> server
    sim --> cli
    sim --> forge
    sim --> git
```

### Crate Responsibilities & Boundary Invariants

| Crate | Kind | Responsibility | Allowed Workspace Dependencies |
| --- | --- | --- | --- |
| `dvalin-core` | lib | Domain IDs, `CanonicalPath`, Merkle trees, diff/merge, capabilities, dyn-compatible traits | **None** |
| `dvalin-proto` | lib | Versioned `v1` RPC/streaming wire types, `SignedCapabilityToken`, CLI JSON/NDJSON schemas | `dvalin-core` |
| `dvalin-cas` | lib | Sharded NVMe `BLAKE3` + `zstd` CAS, LRU hot cache, chunked streaming, `ColdStore` / `TieredCas` | `dvalin-core` |
| `dvalin-store` | lib | Embedded `SQLite` WAL `MetadataStore`, changeset WAL, optimistic CAS refs, leases, audit log | `dvalin-core` |
| `dvalin-workspace` | lib | Shared `ProjectionCache`, CoW checkouts (`clonefile` / `FICLONE` / `OverlayFS`), `O(edited)` status | `dvalin-core` |
| `dvalin-server` | lib + `dvalind` bin | HTTP/2 + `rustls` daemon, Ed25519 RBAC, checkout-free queries, server-side commit/merge/rebase/land | `dvalin-core`, `dvalin-proto`, `dvalin-cas`, `dvalin-store` |
| `dvalin-cli` | lib + `dvalin` bin | Human CLI + deterministic `--json` / `--ndjson` client driving `dvalind` & `dvalin-workspace` | `dvalin-core`, `dvalin-proto`, `dvalin-cas`, `dvalin-workspace` |
| `dvalin-forge` | lib + `dvalin-worker` bin | `dvalin.toml` target graph, `AffectedPruner`, `ActionCache`, `WarmWorkerPool`, `OptimisticLandPipeline`, `BisectEngine`, `HookDispatcher` | `dvalin-core`, `dvalin-proto`, `dvalin-cas`, `dvalin-store`, `dvalin-workspace` |
| `dvalin-git-bridge` | lib | Bidirectional Git object/ref importer and asynchronous mirror exporter | `dvalin-core`, `dvalin-cas`, `dvalin-store` |
| `dvalin-sim` | lib + `dvalin-sim` bin | Deterministic local chaos, conflict-storm, and multi-agent load simulator | All workspace crates |

### Key Structural Rules

1. **`dvalin-core` Purity:** Zero filesystem I/O, zero network crates, zero SQLite/database crates, and zero async runtime crates (`tokio`, `async-std`, `smol`, `mio`, `libc`, etc.). Async trait interfaces (`CasStore`, `ColdStore`, `MetadataStore`, `WorkspaceProvider`) use `#[async_trait]` without runtime coupling.
2. **Storage/Workspace Decoupling:** `dvalin-cas`, `dvalin-store`, and `dvalin-workspace` depend only on `dvalin-core` — never on each other or on `dvalin-server`.
3. **`thiserror` vs `anyhow`:** All pure library crates (`dvalin-core`, `dvalin-proto`, `dvalin-cas`, `dvalin-store`, `dvalin-workspace`, `dvalin-forge`, `dvalin-git-bridge`) and library surfaces of server/CLI/sim define structured errors via `thiserror`; `anyhow` is allowed exclusively in binary entrypoints (`dvalind`, `dvalin`, `dvalin-sim`).

---

## 2. Canonical Domain Model & Wire Protocol (`dvalin-core`, `dvalin-proto`)

See [ADR-0001](adr/0001-core-model-and-wire-protocol.md) for the frozen core model specification:

- **Domain-Separated `BLAKE3` Object IDs (`dvalin-core::hash`):**
  - `BlobId`: `BLAKE3("dvalin:blob:v1\0" || raw_bytes)`
  - `TreeId`: `BLAKE3("dvalin:tree:v1\0" || canonical_tree_bytes)`
  - `ChangesetId`: `BLAKE3("dvalin:changeset:v1\0" || canonical_changeset_bytes)`
  - `ActionKey`: `BLAKE3("dvalin:action:v1\0" || canonical_action_inputs)`
- **Canonical Trees (`dvalin-core::tree`, `dvalin-core::merkle`):**
  - `Tree` stores entries in a UTF-8 byte-sorted `BTreeMap<String, TreeEntry>` (`Regular` `0o100_644`, `Executable` `0o100_755`, `Directory` `0o040_000`, `Symlink` `0o120_000`).
  - `Tree::canonical_bytes()` encodes magic `DVTR\x00\x01`, big-endian entry count, and sorted entries so two identical snapshots produce bit-identical `TreeId`s regardless of construction order.
  - `build_merkle_tree()` constructs bottom-up canonical directory DAGs from flat `LeafEntry` lists.
- **Diff & 3-Way Merge (`dvalin-core::diff`, `dvalin-core::merge`):**
  - `diff_trees()` and `affected_subtrees()` skip identical directory `TreeId`s in `O(1)`, bounding diff work to `O(changed subtrees)`.
  - `merge_trees()` performs deterministic 3-way tree and line-level text merges (`merge_text_3way`), returning either `TreeMergeOutcome::Clean` (plus merged blobs) or path-sorted `TreeMergeConflict` items (`TextContent`, `BinaryContent`, `AddAdd`, `ModifyDelete`, `FileDirectory`) with structured `LineConflictHunk` slices.
- **Wire Protocol (`dvalin-proto::v1`):**
  - `PROTOCOL_VERSION = 1` covering Ed25519 tokens (`SignedCapabilityToken`), chunked CAS transfer (`CasStreamFrame`: `Header`, `Chunk`, `EndOfObject`, `Done`), VCS endpoints, checkout-free queries, `ApiError` (`ApiErrorCode`), `CliExitCode` (`0`, `2`, `3`, `4`, `5`, `6`), `CliJsonEnvelope<T>`, and `NdjsonEvent`.

---

## 3. Content-Addressed Storage & Tiering (`dvalin-cas`)

`LocalNvmeCas` stores immutable blobs and directory trees on local NVMe/SSD with deterministic two-level hex sharding:

```text
<cas_root>/
├── blobs/<ab>/<cd>/<64-hex-digest>.zst
├── trees/<ab>/<cd>/<64-hex-digest>.zst
└── tmp/                                   # Staging dir for atomic NamedTempFile writes
```

- **Compression & Durability:** Payloads are compressed with `zstd` (`DEFAULT_ZSTD_LEVEL = 3`), staged in `<cas_root>/tmp/`, flushed and `sync_all()`ed, and published atomically with `persist_noclobber()` (existing shards are verified against their expected digest on collision).
- **Bounded LRU Hot Cache:** `LocalCasConfig` configures an in-memory `LruCache<ObjectId, Arc<Vec<u8>>>` bounded by total uncompressed bytes (`DEFAULT_MAX_CACHE_BYTES = 64 MiB`) and max single-entry size (`DEFAULT_MAX_CACHE_ENTRY_BYTES = 4 MiB`), tracking `CasCacheStats` (`hits`, `misses`, `entries`, `bytes_used`).
- **Strict Read Verification:** `strict_read_verify = true` verifies the streaming `BLAKE3` digest whenever compressed objects are read from disk or streamed.
- **Bounded-Memory Streaming (`dvalin-cas::stream`):** `negotiate_missing` batches `CasStore::has_many`; `StreamingBlobWriter` and `StreamingBlobReader` stream `64 KiB` (`DEFAULT_CHUNK_SIZE`) chunks (`Decompressed` or `RawCompressed`) with incremental hashing.
- **Tiered Cold Storage (`dvalin-cas::cold`):** `TieredCas` pairs `LocalNvmeCas` with any `ColdStore` (`MemoryColdStore`, `FsColdStore`, or `S3ColdStore` using pure-Rust AWS SigV4) under `ColdWritePolicy::WriteThrough` or `ColdWritePolicy::AsyncWriteBack`. Cold-tier reads verify `BLAKE3` digests before populating local NVMe.

---

## 4. Authoritative Metadata WAL (`dvalin-store`)

`SqliteMetadataStore` implements `MetadataStore` over an embedded `SQLite` database configured with:

- `PRAGMA journal_mode = WAL;`
- `PRAGMA synchronous = NORMAL;`
- `PRAGMA foreign_keys = ON;`
- `PRAGMA busy_timeout = 5000;` (`DEFAULT_BUSY_TIMEOUT_MS`)

### Concurrency Model

- **Single Serialized Writer:** An `AsyncMutex<Connection>` serializes `IMMEDIATE` write transactions on Tokio's blocking thread pool, verifying `Changeset::verify_id()` before insertion.
- **Concurrent Reader Pool:** A `Semaphore`-bounded pool (`DEFAULT_READER_POOL_SIZE = 8`) of `PRAGMA query_only = ON` connections serves history, blame, ref, lease, and audit queries concurrently without blocking on readers.

### Schema (`v001_initial`)

| Table | Purpose | Key Indexes / Guarantees |
| --- | --- | --- |
| `changesets` | Append-only changeset WAL (`seq INTEGER PRIMARY KEY AUTOINCREMENT`, parents, tree, deltas, metadata) | `UNIQUE(repo, changeset_id)` |
| `changeset_paths` | Normalized per-changeset path index populated atomically with each commit | `idx_changeset_paths_lookup(repo, path, seq DESC)` for fast `blame_path` |
| `refs` | Mutable branch pointers (`target`, optimistic `version`, `updated_at_ms`) | Atomic `compare_and_swap_ref(repo, name, expected, new_target)` |
| `workspaces` | Active `WorkspaceLease` metadata (`workspace_id`, `repo`, `owner`, `base_changeset`, `sparse_prefixes_json`) | `idx_workspaces_repo(repo, owner)` |
| `audit_log` | Append-only security & VCS event journal (`seq`, `repo`, `actor`, `action`, `detail_json`) | `idx_audit_log_repo(repo, seq)` |
| `schema_migrations` | Idempotent versioned schema migration ledger | `LATEST_SCHEMA_VERSION = 1` |

---

## 5. Copy-on-Write Workspaces & `O(edited)` Status (`dvalin-workspace`)

`LocalWorkspaceProvider` separates immutable read-only tree projections from cheap, isolated writable workspaces:

```text
<cache_root>/
└── <tree_id>/                  # Shared read-only projection (single-flight per TreeId)
    ├── ...materialized files...
    ├── .manifest.json          # ProjectionManifest (sorted paths, BlobIds, sizes, FileModes)
    └── .baseline.idx           # Pre-captured BaselineIndex (DVWSIDX\t1\t<count>)

<workspaces_root>/
├── .dvalin-state/
│   ├── <ws_id>.idx             # Workspace-specific BaselineIndex (sparse-filtered if applicable)
│   └── <ws_id>.meta.json       # WorkspaceRecord (backend, root_tree, base_changeset, overlay paths)
└── <ws_id>/                    # Writable CoW workspace directory (or OverlayFS merged mount)
```

### Materialization & OS CoW Backends (`CowBackendPreference`)

1. **Single-Flight Shared Projection (`ProjectionCache`):** Concurrent `materialize()` calls targeting the same `TreeId` share an in-process per-tree async lock so the CAS DAG is traversed and blobs are written to `<cache_root>/<tree_id>/` at most once.
2. **Backend Selection (`CowBackendPreference::Auto`):**
   - **macOS (`MacOsClonefile`):** Uses APFS whole-directory `clonefile()` (`reflink_copy::reflink`) when full-tree timestamps can be preserved (`O(1)` directory clone without duplicating blocks), falling back cleanly to per-file `reflink_or_copy` or copy when sparse prefixes are requested or across filesystems (`EXDEV`/`ENOTSUP`).
   - **Linux `FICLONE` (`LinuxFiclone`):** Uses `FICLONE` ioctl reflinks on XFS/Btrfs with portable fallback on unsupported filesystems.
   - **Linux `OverlayFS` (`LinuxOverlayFs`):** Mounts `lowerdir` (shared CAS projection) + writable `upperdir` + `workdir` onto `merged`, falling back cleanly to `LinuxFiclone` / `FallbackCopy` when unprivileged (`CAP_SYS_ADMIN` unavailable) or on unsupported filesystems (`tmpfs`).
   - **Portable (`FallbackCopy`):** Recursive copy fallback for unsupported filesystems.
3. **Sparse Checkouts:** Passing `sparse_prefixes` materializes only matching subtrees (`CanonicalPath::starts_with_prefix`) and filters `<ws_id>.idx` accordingly so unmaterialized files never appear as `Deleted`.

### `O(edited)` Dirty Detection

`LocalWorkspaceProvider` avoids full-repo content hashing:

- **`DirtyJournal`:** Optional thread-safe in-memory edit log (`journal_status`) recording explicit agent mutations in `O(1)` per edit (collapsing `Added` + `Deleted` into clean).
- **`OverlayFS` Upperdir Scan (`scan_overlay_upperdir`):** Walks only `upperdir` in `O(edited)` time without touching `lowerdir`, interpreting `.wh.<name>`, `.wh..wh..opq`, and `(0, 0)` character-device whiteout nodes.
- **Parallel Stat-Only Baseline Scan (`scan_dirty_entries`):** Walks directories across `std::thread::scope` workers comparing `fs::symlink_metadata` (`size`, `mtime_ns`, `is_symlink`) against the `.idx` baseline without reading untouched file contents. `diff_workspace()` reads and hashes **only** files flagged dirty.

---

## 6. Control Plane Daemon & Checkout-Free APIs (`dvalin-server` / `dvalind`)

`dvalind` exposes a versioned `/v1/...` HTTP/2 + `rustls` REST/streaming router (`build_router` in `dvalin-server::transport`):

| Method & Path | Required Capability | Description |
| --- | --- | --- |
| `GET /v1/health` | None | Readiness probe returning `{ "status": "ok", "version": 1 }` |
| `POST /v1/cas/has-many` | `Read` | Batched object existence negotiation (`HasManyRequest` -> `present`/`missing`) |
| `POST /v1/cas/put-batch` | `Write` | Verified `CasStreamFrame` ingestion (`BLAKE3` digest + size checks) |
| `POST /v1/cas/get-batch` | `Read` | Streaming `CasStreamFrame` object download (`64 KiB` chunks) |
| `GET /v1/refs/{repo}` | `Read` | Lists all refs in `repo` |
| `GET /v1/changesets/{repo}/{changeset_id}` | `Read` | Retrieves a `StoredChangeset` |
| `POST /v1/vcs/commit` | `Write` (per delta) + `Land` (if `update_ref`) | Persists `Changeset`, optionally advances `update_ref` via CAS |
| `POST /v1/vcs/merge` | `Write` + `Land` (if `target_ref`) | Server-side LCA (`find_lca`) + 3-way merge (`MergeResponse::Clean` / `Conflicts`) |
| `POST /v1/vcs/rebase` | `Write` | Server-side commit stack replay onto `onto` |
| `POST /v1/vcs/land` | `Land` | Optimistic landing onto `target_ref` with bounded auto-merge CAS retries (`MAX_LAND_RETRIES = 64`) |
| `POST /v1/query/read` | `Read` (path-scoped) | Checkout-free file byte read with optional `offset` and `limit_bytes` |
| `POST /v1/query/tree` | `Read` (dir-scoped) | Checkout-free directory listing (`recursive` optional) |
| `POST /v1/query/diff` | `Read` (prefix-scoped) | Server-side Merkle diff between two changesets |
| `POST /v1/query/history` | `Read` | First-parent changeset history walk |
| `POST /v1/query/blame` | `Read` (path-scoped) | Path-level blame lookup via `changeset_paths` index |
| `POST /v1/query/affected` | `Read` | Changed deltas + `AffectedSubtree` Merkle hashes for CI pruning |

---

## 7. The Forge CI Engine (`dvalin-forge` / `dvalin-worker`)

The Forge replaces external YAML CI runners with VCS-native Merkle scheduling:

1. **Target Graph (`dvalin-forge::graph`):** Parses `[forge]` and `[targets.<name>]` / `[[targets]]` from `dvalin.toml`, validates target names and non-empty commands, detects cycles, precomputes deterministic dependencies-first topological order (`topo_order`), and partitions compiled globs into an `O(depth)` `SourceGlobIndex` (`exact_literals`, `root_bucket`, `prefix_buckets`).
2. **Merkle Pruning (`dvalin-forge::prune`):** `AffectedPruner` compares two `TreeId`s (`prune_trees` / `prune_snapshots`) skipping identical directory Merkle subtrees in `O(1)`, computes direct glob matches, propagates reverse dependents in a single topological pass, and computes deterministic domain-separated transitive target input digests (`compute_target_digest`).
3. **Action Cache (`dvalin-forge::action_cache`):** Computes canonical `ActionKey`s over `(target_name, target_merkle, sorted_deps, toolchain_hash, command, filtered_env)` (stripping all non-allowlisted host env vars), persists `ActionResult` metadata under `<cache_dir>/actions/<ab>/<cd>/<key>.json`, stores `stdout`, `stderr`, and output artifact Merkle trees in `CasStore`, and hydrates cached outputs safely back into workspaces.
4. **Warm CoW Worker Pool (`dvalin-forge::worker`, `dvalin-forge::sandbox`):** `WarmWorkerPool` bounds concurrency with a Tokio `Semaphore`, materializes an ephemeral CoW workspace per `WorkerJob`, runs commands inside `SandboxRunner` (`env_clear()`, process-group timeouts, Linux namespaces/cgroups v2 or macOS isolated subprocesses), persists stdio blobs into CAS, streams `WorkerEvent`s, and always destroys ephemeral workspaces.
5. **Optimistic Landing, Bisect & Compensating Revert (`dvalin-forge::queue`, `dvalin-forge::bisect`):**
   - `OptimisticLandPipeline` gates individual candidates against affected `Fast` targets (`submit_candidate`) and flushes `Heavy` verification in configurable batches (`flush_heavy_batch`, default `batch_size = 10`, `max_flaky_retries = 2`).
   - Persistent `Heavy` failures trigger `BisectEngine` (`O(log N)` binary search reusing `ActionCache`) to pinpoint the exact culprit commit, followed by `RevertPlan` (`merge_trees(base = culprit.tree_id, ours = batch_head_tree, theirs = culprit.parent_tree)`) to excise the culprit while preserving subsequent clean commits.
6. **Model-Agnostic Agent Hooks (`dvalin-forge::hooks`):** `HookDispatcher` invokes external conflict-resolution or failure-triage agents via `CliSubprocess` (`SandboxRunner`) or `HttpWebhook` (`reqwest`), validating every proposed patch against `CapabilityScope` and downgrading failures safely to `HookOutcome::Fallback`.

---

## 8. Git Bridge & Chaos Simulator (`dvalin-git-bridge`, `dvalin-sim`)

- **`dvalin-git-bridge`:** Occupies its own leaf-adjacent DAG boundary (`dvalin-core`, `dvalin-cas`, `dvalin-store`) for bidirectional Git commit/tree/ref import and asynchronous mirror export without introducing Git coupling into `dvalin-core` or `dvalin-server`.
- **`dvalin-sim`:** Boots a live in-process `dvalind` server (`ServerHandle::spawn`), spawns `1..=200` concurrent simulated engineering/AI agents driven by a deterministic PRNG (`seed`), executes sparse CoW checkouts, edits, commits, landings, forced 3-way conflict storms, checkout-free queries, and simulated client restarts, and verifies that `lost_commits == 0` and the final `refs/heads/main` Merkle tree hashes cleanly.
