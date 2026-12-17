# ADR-0004: Crash-Safe Batched CAS Writes and `pnpm` Override Scoping

- **Status:** Accepted
- **Date:** 2026-12-17
- **Affected Crates:** `dvalin-core`, `dvalin-cas`, `dvalin-forge`, `dvalin-git-bridge`, `dvalin-server`

## Context

Replaying Milestone M7 against a 2,018-file / 22-package TypeScript monorepo (`pnpm-lock.yaml` v9.0, 18.7k lines, 28 importers, 30 commits) surfaced two practical bottlenecks:

1. **Global `overrides:` blast radius in `pnpm-lock.yaml`:** Hashing the top-level `overrides` map globally inside `PnpmLockfileAnalyzer::analyze_importers` invalidated 22/22 targets whenever a dependency override was added for a security-audit bump, even though `pnpm` already materializes active overrides into the resolved `importers`, `packages`, and `snapshots` sections traversed per importer.
2. **Serial per-object CAS `fsync` bottleneck during bulk ingestion:** Because `CasStore` only exposed single-object `put_blob` and `put_tree`, `LocalNvmeCas` performed serial `spawn_blocking` -> compress -> temp-file `sync_all()` -> `persist_noclobber()` -> `sync_parent_dir()` per object. Across ~2,656 cold Git objects on APFS/NVMe, serial durability syscalls dominated cold import latency (~22.6 s out of ~23.8 s).

## Decision Drivers

- Preserve strict crash durability: every newly persisted shard file MUST be `sync_all()`ed before atomic `persist_noclobber`, and every unique newly touched parent shard directory MUST be `fsync`ed (`sync_dir_path`) before returning success or appending `MetadataStore` references.
- Preserve M6 GC online ABA protection (`touch_shard_mtime` on pre-existing or `AlreadyExists` shards) and corrupt-shard verification.
- Preserve backward compatibility for all downstream `CasStore` implementors (including test mocks).
- Maintain `AGENTS.md` acyclic DAG and security invariants (`unsafe_code = "forbid"`, pure-Rust crypto/YAML, zero vendor branding).

## Decision

### 1. Default-Implemented Batch Write Methods on `CasStore` (`dvalin-core::traits`)

Extend `dvalin_core::CasStore` with two default-implemented async methods:

```rust
async fn put_blobs_batch(&self, blobs: &[Vec<u8>]) -> Result<Vec<BlobId>> {
    let mut ids = Vec::with_capacity(blobs.len());
    for blob in blobs {
        ids.push(self.put_blob(blob).await?);
    }
    Ok(ids)
}

async fn put_trees_batch(&self, trees: &[Tree]) -> Result<Vec<TreeId>> {
    let mut ids = Vec::with_capacity(trees.len());
    for tree in trees {
        ids.push(self.put_tree(tree).await?);
    }
    Ok(ids)
}
```

- Returned ID vectors preserve exact positional correspondence with the input slices (including duplicate inputs within the same batch).
- **`LocalNvmeCas` (`dvalin-cas`):** Overrides `put_blobs_batch` and `put_trees_batch` using `put_plain_objects_batch` and a Two-Phase Batch Durability model:
  - Upfront atomic size validation against `LocalCasConfig::max_decompressed_bytes` (`CasError::ObjectTooLarge`).
  - Within-batch `ObjectId` deduplication.
  - **Phase 1 (Staged File Durability):** Bounded concurrent compression, `NamedTempFile` write, fast staged file flush (`rustix::fs::fsync` on Apple/APFS to flush file data/metadata without per-file `F_FULLFSYNC` volume stalls, `sync_data`/`fdatasync` on non-Apple Unix, `sync_all` elsewhere), and atomic `persist_noclobber` (`concurrency = available_parallelism.clamp(2, 8)`), awaiting all spawned tasks cleanly before returning.
  - Existing shards undergo `touch_shard_mtime` + `verify_compressed_file_sync` without unnecessary rewrites.
  - **Phase 2 (Deduplicated Directory Sync):** Unique newly written parent shard directories are deduplicated into a `BTreeSet<PathBuf>` and `fsync`ed once per directory concurrently (`rustix::fs::fsync` on Apple/APFS; `sync_dir_path` elsewhere).
  - **Phase 3 (Batch Volume Barrier on Apple/APFS):** When at least one new shard was persisted on `target_vendor = "apple"`, execute a single batch-level `File::open(&root_dir)?.sync_all()` (`F_FULLFSYNC`) barrier to flush the APFS transaction log and controller write cache for the entire batch before returning success.
  - Cumulative `puts` / `put_bytes` metrics (`CasCacheStats`) and RAM LRU hot-cache entries are updated in a single mutex acquisition after disk durability succeeds.
- **`TieredCas` (`dvalin-cas`), `/v1/cas/put-batch` (`dvalin-server`), and `GitImporter` (`dvalin-git-bridge`):**
  - `TieredCas` delegates local batch writes to `LocalNvmeCas` and propagates unique objects to `ColdStore`.
  - `ingest_cas_frames` verifies all incoming frames upfront, negotiates existence via `has_many`, and persists missing blobs/trees through `put_blobs_batch` / `put_trees_batch`.
  - `GitImporter` buffers newly seen blobs (up to `128` blobs or `16 MiB` uncompressed), newly created `Tree` nodes (`128` trees), and pending changesets (`64` commits), flushing strictly in `blobs -> trees -> SQLite MetadataStore changesets` durability order.

### 2. Scoped `pnpm-lock.yaml` `overrides` Handling (`dvalin-forge::lockfile::pnpm`)

Remove top-level `overrides` from global hashing in `PnpmContext::encode_importer_closure`. Affected importers already observe every effective override through resolved `importers`, `packages`, and `snapshots` entries, while unrelated importers retain bit-identical `importer_dep_digest` values and Action Cache hits. `settings`, `pnpmfileChecksum`, `packageExtensionsChecksum`, and visited-package `patchedDependencies` remain included.

## Consequences

### Positive
- Adding/updating `pnpm.overrides` for transitive CVE remediation invalidates only importers whose resolved subgraph changed.
- Bulk ingestion paths (`GitImporter`, `/v1/cas/put-batch`, `LocalNvmeCas`, `TieredCas`) amortize thread-pool handoffs, compress/write objects in parallel, and deduplicate parent-directory `fsync` syscalls without relaxing crash-safety guarantees.

### Negative / Trade-offs
- Batched CAS ingestion buffers up to one bounded batch (`128` blobs / `16 MiB`) in memory before flushing; single-call errors abort before `MetadataStore` records changesets, though individual content-addressed objects written before failure may remain cleanly in CAS until GC.

## Verification & Compatibility

- Verified by `crates/dvalin-forge/tests/lockfile_pruning.rs` (`pnpm_override_only_invalidates_importers_using_overridden_package` covering LF/CRLF parity, `AffectedPruner`, and `ActionCache` hits), `crates/dvalin-cas/tests/local_cas.rs` (`put_blobs_batch_and_put_trees_batch_dedup_lru_mtime_and_size_limit`), `crates/dvalin-cas/tests/stream_and_cold.rs`, `crates/dvalin-git-bridge/tests/git_bridge_roundtrip.rs`, `crates/dvalin-server/tests/server_integration.rs`, and `tests/architecture_dag.rs`.
- Default `CasStore` trait methods preserve 100% source compatibility for existing test mocks and external implementations.
