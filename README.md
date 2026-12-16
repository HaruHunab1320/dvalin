<img src="assets/icon.svg" width="64" height="64" alt="">

# Dvalin

**Dvalin** is an open-source, server-first source control system, instant Copy-on-Write (CoW) workspace manager, and VCS-native Merkle-cached CI engine (**The Forge**) written in pure Rust (`MIT OR Apache-2.0`).

It runs **100% locally at $0 cloud cost** on macOS and Linux and deploys cleanly onto a single on-premises Linux host serving human engineers and autonomous coding agents.

---

## Feature Matrix

| Subsystem | Capabilities |
| --- | --- |
| **Content-Addressed Storage (`dvalin-cas`)** | Domain-separated `BLAKE3` (`BlobId`, `TreeId`, `ChangesetId`), `zstd` two-level hex sharding, bounded LRU hot cache, `strict_read_verify`, `64 KiB` chunked streaming, and optional `ColdStore` / `TieredCas` (`MemoryColdStore`, `FsColdStore`, pure-Rust SigV4 `S3ColdStore`). |
| **Authoritative Metadata WAL (`dvalin-store`)** | Embedded `SQLite` WAL with serialized `IMMEDIATE` writer + concurrent `query_only` reader pool, append-only changeset WAL, path-indexed blame, optimistic `compare_and_swap_ref`, workspace leases, and security `audit_log`. |
| **Instant CoW Workspaces (`dvalin-workspace`)** | Single-flight shared `ProjectionCache`, macOS APFS `clonefile()`, Linux `FICLONE` / `OverlayFS`, portable copy fallback, sparse prefix checkouts, `DirtyJournal`, `OverlayFS` `upperdir` whiteout scanning, and `O(edited)` stat-only status. |
| **Control Plane (`dvalin-server` / `dvalind`)** | Pure-Rust `HTTP/2 + rustls` (`ALPN h2`) server, Ed25519 capability tokens (`CapabilityScope` repo/permission/path-prefix RBAC), checkout-free `/v1/query/*` APIs, server-side `find_lca` 3-way merge/rebase, and bounded auto-merge optimistic `land`. |
| **Ergonomic & Agent CLI (`dvalin-cli` / `dvalin`)** | Human-readable output plus deterministic `--json` (`CliJsonEnvelope`) and streaming `--ndjson` (`NdjsonEvent`) modes with stable exit codes (`0`, `2`, `3`, `4`, `5`, `6`). |
| **The Forge CI (`dvalin-forge` / `dvalin-worker`)** | `dvalin.toml` acyclic `TargetGraph`, `O(changed subtrees)` Merkle `AffectedPruner`, `ActionCache` with safe artifact hydration, sandboxed `WarmWorkerPool` (`env_clear()`, process-group timeouts, Linux namespaces/cgroups v2), `OptimisticLandPipeline`, `O(log N)` `BisectEngine` + 3-way compensating reverts, and model-agnostic `HookDispatcher` (CLI subprocess / HTTP webhook). |
| **Git Interop & Chaos Testing (`dvalin-git-bridge`, `dvalin-sim`)** | Dedicated Git import/mirror bridge crate and deterministic multi-agent simulator (`1..=200` concurrent agents, conflict storms, TLS, and end-to-end `BLAKE3` Merkle verification). |

---

## Documentation & Release Kit

- **[Quickstart Guide](docs/QUICKSTART.md):** Boot `dvalind`, mint scoped tokens, create CoW workspaces, query without checkouts, start `dvalin-worker`, and run `dvalin-sim` in `< 5 minutes`.
- **[System Architecture](docs/ARCHITECTURE.md):** Acyclic 10-crate DAG, `dvalin-core` purity invariants, Merkle/CAS/SQLite internals, CoW backends, and `/v1/...` endpoints.
- **[The Forge Migration Guide](docs/FORGE-MIGRATION.md):** Complete `dvalin.toml` schema, migrating from traditional YAML CI, optimistic batching & auto-bisect, and AI agent hooks.
- **[Benchmarks & Reproducibility](docs/BENCHMARKS.md):** Benchmark harness (`benches/run_benchmarks.sh`), hardware capture template, enforced SLOs, and metric tables.
- **[Security Policy & Threat Model](SECURITY.md):** Vulnerability disclosure policy, Ed25519 RBAC, `rustls` TLS, `BLAKE3` integrity, symlink/path hardening, and sandbox/hook containment.
- **[Contributing Guide](CONTRIBUTING.md)** & **[Engineering Contract](AGENTS.md):** Coding standards, `thiserror` vs `anyhow` rules, `deny.toml` bans, and ADR policy ([ADR-0001](docs/adr/0001-core-model-and-wire-protocol.md)).

---

## Workspace Overview

Dvalin is structured into 10 strictly acyclic crates verified by [tests/architecture_dag.rs](tests/architecture_dag.rs):

- `dvalin-core` — Pure deterministic domain model, canonical Merkle trees, diff/merge, and trait contracts (zero I/O or async runtime deps)
- `dvalin-proto` — Versioned `v1` wire schemas, Ed25519 capability tokens, and CLI JSON/NDJSON envelopes
- `dvalin-cas` — Sharded NVMe `BLAKE3 + zstd` CAS, LRU cache, streaming transfer, and `ColdStore` tiering
- `dvalin-store` — Embedded `SQLite` WAL `MetadataStore`, changeset WAL, optimistic CAS refs, and `audit_log`
- `dvalin-workspace` — Cross-platform CoW workspaces (`clonefile`, `FICLONE`, `OverlayFS`), sparse checkouts, and `O(edited)` status
- `dvalin-server` (`dvalind`) — Authoritative `HTTP/2 + rustls` daemon and checkout-free query endpoints
- `dvalin-cli` (`dvalin`) — CLI client for humans and coding agents
- `dvalin-forge` (`dvalin-worker`) — Merkle target pruner, Action Cache, warm CoW worker pool, optimistic batching, auto-bisect, and agent hooks
- `dvalin-git-bridge` — Bidirectional Git importer and async mirror exporter
- `dvalin-sim` (`dvalin-sim`) — Deterministic local multi-agent chaos and load simulator

---

## Local Verification & Benchmarks

Run the full quality, security, and boundary gate:

```sh
just check
```

(`just check` runs `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo deny check`, `cargo nextest run --workspace`, `cargo test --workspace --doc`, and `cargo nextest run -p dvalin-sim --test architecture_dag`.)

Run the local multi-agent simulator or full benchmark suite:

```sh
just sim --agents 50 --json
./benches/run_benchmarks.sh
```

---

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
