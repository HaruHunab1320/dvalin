# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-17

Initial public preview release covering Milestones **M0–M7.1** and Linux `6.12` compatibility hardening.

### Added

- **Pure Domain & Merkle Core (`dvalin-core`, `dvalin-proto`):**
  - Domain-separated `BLAKE3` identifiers (`BlobId`, `TreeId`, `ChangesetId`, `ActionKey`), canonical UTF-8 sorted trees (`DVTR\x00\x01`), `O(changed subtrees)` Merkle diff/pruning, deterministic 3-way line merge, and `MAX_MERKLE_WALK_*` / `MAX_SYMLINK_HOPS` / Unicode case-collision guards.
  - Versioned `v1` wire protocol schemas, capability tokens (`Ed25519` strict signatures, `not_before_ms`, revocation, PoP headers), Forge coordinator job contracts, and deterministic `--json` / `--ndjson` CLI envelopes.
- **Content-Addressed Storage & SQLite WAL (`dvalin-cas`, `dvalin-store`):**
  - `LocalNvmeCas` (`zstd` sharding, bounded LRU cache, `strict_read_verify`, `64 KiB` streaming), optional `TieredCas` / `ColdStore` (`Memory`, `Fs`, pure-Rust SigV4 `S3`), and crash-safe `put_blobs_batch` / `put_trees_batch` (`ADR-0004`).
  - `SqliteMetadataStore` (v2 schema) with serialized `IMMEDIATE` writer, concurrent `query_only` reader pool, per-repo `repo_objects` CAS ownership isolation, `revoked_tokens`, `forge_jobs` lease queue, path-indexed blame, and `audit_log`.
- **Cross-Platform CoW Workspaces (`dvalin-workspace`):**
  - Shared single-flight `ProjectionCache`, `OverlayFS` (`O(edited)` `upperdir` + whiteout/opaque xattr scanning), macOS APFS `clonefile()`, Linux `FICLONE`, sparse prefix checkouts, and `DVWSIDX\t2` `(ino, ctime_ns, mode_exec, blob_id)` + racy-stat `BLAKE3` verification (`ADR-0005`).
- **Control Plane, CLI & Forge CI (`dvalin-server`, `dvalin-cli`, `dvalin-forge`):**
  - Pure-Rust `HTTP/2 + rustls` (`dvalind`) with optional mTLS (`--tls-client-ca`), PoP enforcement, checkout-free `/v1/query/*`, optimistic server `land`, Prometheus `/metrics`, and `dvalind import-git` / `mirror-git` CLI commands.
  - `dvalin` CLI with atomic `0o600` key/config storage and transactional workspace refresh.
  - **The Forge (`dvalin-worker`):** acyclic `dvalin.toml` `TargetGraph`, pluggable per-importer `LockfileAnalyzer` (`pnpm` with scoped `overrides`, `npm`, `cargo`, `uv`, `generic`), trust-tiered `ActionCache` & CoW `EnvLayerCache` (`main/` vs `pr/`), Linux `unshare + pivot_root + cgroups v2` sandbox isolation (`procps-ng`-safe PGID reaping, operator env ceiling, secret stripping), remote `WorkerDispatcher`, `OptimisticLandPipeline`, `O(log N)` bisect & 3-way compensating reverts, and SSRF-hardened agent hooks.
- **Git Bridge, Chaos Simulator & Operations (`dvalin-git-bridge`, `dvalin-sim`, `deploy/`):**
  - Incremental streaming delta Git import (compatible with Git `2.39+`) and async mirror export.
  - Deterministic `1..=200`-agent chaos simulator (`dvalin-sim`) and single-host Linux `systemd` deployment templates (`deploy/`).
