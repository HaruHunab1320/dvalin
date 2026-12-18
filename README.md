<div align="center">

<img src="assets/dvalin-logo.png" width="148" alt="Dvalin Dwarven Forge Emblem">

# Dvalin

**Server-first source control, instant CoW workspaces, and VCS-native Merkle CI in pure Rust.**

[![CI](https://github.com/HaruHunab1320/dvalin/actions/workflows/ci.yml/badge.svg)](https://github.com/HaruHunab1320/dvalin/actions/workflows/ci.yml)
[![Release v0.1.0](https://img.shields.io/badge/release-v0.1.0-d97706?style=flat-square)](CHANGELOG.md)
[![Rust 1.100+](https://img.shields.io/badge/rust-1.100%2B-dea584?style=flat-square&logo=rust&logoColor=white)](rust-toolchain.toml)
[![100% Safe Rust](https://img.shields.io/badge/100%25%20Safe%20Rust-zero%20unsafe-2ea043?style=flat-square)](SECURITY.md)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-3b82f6?style=flat-square)](LICENSE-MIT)

</div>

**Dvalin** is an open-source, server-first source control system, instant Copy-on-Write (CoW) workspace manager, and VCS-native Merkle-cached CI engine (**The Forge**) written in pure Rust (`MIT OR Apache-2.0`).

It runs **100% locally at $0 cloud cost** on macOS and Linux and deploys onto a single on-premises Linux host serving both human engineers and autonomous coding agents—with bidirectional Git import and mirror export built in.

---

## Why Dvalin?

Git was built for offline humans carrying full repository clones. When dozens of autonomous coding agents and CI runners operate continuously against a shared repository, full clones, `O(N)` working-tree status scans, lockfile cache misses, and external CI runners quickly dominate compute cost and wait times.

Dvalin flips the model cleanly:

1. **Authoritative Server + Streaming `BLAKE3` CAS:** History, refs, 3-way merges, and checkout-free reads/diffs/blame live on one `HTTP/2 + rustls` daemon (`dvalind`), backed by `zstd`-compressed sharded storage and a `SQLite` WAL metadata store.
2. **Instant `O(1)` CoW Workspaces:** Agents materialize ephemeral working trees via OS-native Copy-on-Write (`OverlayFS` on Linux, `clonefile()` on macOS APFS, `FICLONE` on XFS/Btrfs) and scan dirty state in `O(edited)` time without re-hashing untouched files.
3. **VCS-Native CI (**The Forge**):** `AffectedPruner` short-circuits identical directory Merkle subtrees in `O(1)` (`< 1 ms` on 10k-file graphs), scopes root lockfile bumps per package (`pnpm`, `npm`, `Cargo`, `uv`), hydrates shared dependency layers (`node_modules`, `.venv`) via CoW, and batches optimistic merges with `O(log N)` bisect & compensating reverts.

---

## Project Status (`v0.1.0` Preview) & Non-Goals

Dvalin is at **`v0.1.0` Public Preview** (Milestones **M0–M7.1** plus Linux `6.12` soak fixes):

- **Verified today:** `261` macOS / `262` Linux workspace tests, `27` doc-tests, `7` DAG boundary tests, `cargo-deny` supply-chain checks, `100`-agent chaos simulations (`0` lost commits, Merkle root verified), real monorepo/app replays, and Linux `6.12` kernel execution (`OverlayFS` `6.27 ms` / `10k` files, `unshare + pivot_root`, `cgroups v2`, `dvalin-sim` `28.5 merges/s` at `1.00 ms` setup `p95`).
- **On-prem deployment note:** Systemd units and host bootstrap scripts live in [deploy/](deploy/ONPREM-OPS.md); long-running bare-metal Linux `systemd` soak telemetry is still in progress.
- **Intentional V1 non-goals:** Distributed multi-region consensus and offline peer-to-peer sync are omitted in V1 by design (storage and workspace backends remain cleanly abstracted behind async traits for future horizontal scale, and `dvalind mirror-git` keeps GitHub/Git remote exit risk near zero).

---

## Feature Matrix

| Subsystem | Capabilities |
| --- | --- |
| **Content-Addressed Storage (`dvalin-cas`)** | Domain-separated `BLAKE3` (`BlobId`, `TreeId`, `ChangesetId`, `ActionKey`), `zstd` two-level hex sharding, crash-safe batched writes with Two-Phase durability ([ADR-0004](docs/adr/0004-cas-batch-writes-and-lockfile-override-scoping.md)), bounded LRU hot cache, `strict_read_verify`, `64 KiB` chunked streaming, and optional `ColdStore` / `TieredCas` (`MemoryColdStore`, `FsColdStore`, pure-Rust SigV4 `S3ColdStore`). |
| **Authoritative Metadata WAL (`dvalin-store`)** | Embedded `SQLite` WAL with serialized `IMMEDIATE` writer + concurrent `query_only` reader pool, schema v2 (`repo_objects` per-repo CAS ownership, `revoked_tokens`, `forge_jobs` lease queue), path-indexed blame, optimistic `compare_and_swap_ref`, workspace leases, and security `audit_log`. |
| **Instant CoW Workspaces (`dvalin-workspace`)** | Single-flight shared `ProjectionCache`, macOS APFS `clonefile()`, Linux `OverlayFS` (with `upperdir` whiteout & opaque xattr scanning) / `FICLONE` / portable copy fallback, sparse prefix checkouts, `DVWSIDX\t2` `(ino, ctime_ns, mode_exec, blob_id)` + racy-stat `BLAKE3` verification, and `O(edited)` status. |
| **Control Plane (`dvalin-server` / `dvalind`)** | Pure-Rust `HTTP/2 + rustls` (`ALPN h2`) daemon, optional mTLS (`--tls-client-ca`), Ed25519 capability tokens (`not_before_ms`, revocation, Proof-of-Possession `x-dvalin-pop-*`, repo/permission/path-prefix RBAC), checkout-free `/v1/query/*` APIs, server-side `find_lca` 3-way merge/rebase, bounded optimistic `land`, Prometheus `/metrics`, and `/v1/forge/jobs*` coordinator. |
| **Ergonomic & Agent CLI (`dvalin-cli` / `dvalin`)** | Human-readable output plus deterministic `--json` (`CliJsonEnvelope`) and streaming `--ndjson` (`NdjsonEvent`) modes with atomic `0o600` config/keygen, transactional workspace refresh, and stable exit codes (`0`, `2`, `3`, `4`, `5`, `6`). |
| **The Forge CI (`dvalin-forge` / `dvalin-worker`)** | `dvalin.toml` acyclic `TargetGraph`, `O(changed subtrees)` Merkle `AffectedPruner`, pluggable `LockfileAnalyzer` (`pnpm` v6/v9 with scoped `overrides`, `npm` v2/v3, `cargo` v3/v4, `uv`, `generic`), trust-tiered `ActionCache` & `EnvLayerCache` (`main/` vs `pr/`), sandboxed `WarmWorkerPool` (Linux `unshare + pivot_root` + `cgroups v2`, operator env ceiling + secret stripping), `WorkerDispatcher`, `OptimisticLandPipeline`, `O(log N)` `BisectEngine` + 3-way compensating reverts, and SSRF-hardened `HookDispatcher`. |
| **Git Interop & Chaos Testing (`dvalin-git-bridge`, `dvalin-sim`)** | Incremental delta Git importer (`dvalind import-git` compatible with Git `2.39+`) and async mirror exporter (`dvalind mirror-git`), plus a deterministic `1..=200`-agent chaos simulator with forced conflicts and end-to-end `BLAKE3` verification. |

---

## Quickstart (Local Zero-Cost)

Prerequisites: Rust toolchain pinned by [rust-toolchain.toml](rust-toolchain.toml), [`just`](https://just.systems), [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny), and [`cargo-nextest`](https://nexte.st).

```sh
git clone https://github.com/HaruHunab1320/dvalin.git
cd dvalin

# Run full workspace fmt, clippy (--pedantic), cargo-deny, nextest, doc-tests, and DAG check
just check

# Run the local 50-agent chaos & merge-storm simulation (no cloud services needed)
just sim --agents 50 --json
```

See the **[Quickstart Guide](docs/QUICKSTART.md)** to boot `dvalind`, import an existing Git repository (`dvalind import-git`), mint least-privilege Ed25519 capability tokens, check out CoW workspaces, and start `dvalin-worker` locally.

---

## Documentation & Release Kit

- **[Quickstart Guide](docs/QUICKSTART.md):** Boot `dvalind`, import Git history, mint scoped tokens, create CoW workspaces, query without checkouts, start `dvalin-worker`, and run `dvalin-sim`.
- **[System Architecture](docs/ARCHITECTURE.md):** Acyclic 10-crate DAG, `dvalin-core` purity invariants, Merkle/CAS/SQLite v2 internals, CoW backends, and `/v1/...` endpoints.
- **[The Forge Migration Guide](docs/FORGE-MIGRATION.md):** Complete `dvalin.toml` schema (`[forge.lockfiles.*]`, `[env_layers.*]`), migrating from traditional YAML CI, optimistic batching & auto-bisect, and AI agent hooks.
- **[On-Premises Operations Guide](deploy/ONPREM-OPS.md):** Single-host Linux provisioning (`bootstrap-host.sh`), `systemd` units, TLS/mTLS setup, Prometheus metrics, and backups.
- **[Benchmarks & Reproducibility](docs/BENCHMARKS.md):** Benchmark harness (`benches/run_benchmarks.sh`), macOS APFS & Linux `6.12` `OverlayFS` measurements, and SLO budgets.
- **[Security Policy & Threat Model](SECURITY.md):** Vulnerability disclosure policy, Ed25519 PoP & RBAC, mTLS, `rustls`, `BLAKE3` integrity, multi-symlink/path hardening, and sandbox/hook containment.
- **[Architectural Decision Records](docs/adr/README.md):** Index of accepted ADRs ([0001](docs/adr/0001-core-model-and-wire-protocol.md)–[0005](docs/adr/0005-linux-sandbox-overlayfs-and-cross-platform-cow.md)) and [ADR template](docs/adr/0000-template.md).
- **[Changelog](CHANGELOG.md)** · **[Contributing Guide](CONTRIBUTING.md)** · **[Code of Conduct](CODE_OF_CONDUCT.md)** · **[Engineering Contract](AGENTS.md)**

---

## Workspace Overview

Dvalin is structured into 10 strictly acyclic crates verified at test time by [tests/architecture_dag.rs](tests/architecture_dag.rs) (`just boundary`):

- `dvalin-core` — Pure deterministic domain model, canonical Merkle trees, diff/merge, symlink-chain/case-collision guards, and trait contracts (zero I/O or async runtime deps)
- `dvalin-proto` — Versioned `v1` wire schemas, Forge coordinator contracts, Ed25519 capability tokens, and CLI JSON/NDJSON envelopes
- `dvalin-cas` — Sharded NVMe `BLAKE3 + zstd` CAS, crash-safe batched writes, LRU cache, streaming transfer, and `ColdStore` tiering
- `dvalin-store` — Embedded `SQLite` WAL `MetadataStore`, changeset WAL, `repo_objects`, `revoked_tokens`, `forge_jobs`, optimistic CAS refs, and `audit_log`
- `dvalin-workspace` — Cross-platform CoW workspaces (`clonefile`, `OverlayFS`, `FICLONE`), sparse checkouts, `DVWSIDX\t2` baseline index, and `O(edited)` status
- `dvalin-server` (`dvalind`) — Authoritative `HTTP/2 + rustls` daemon, PoP/mTLS auth, checkout-free query endpoints, Forge coordinator, and `import-git` / `mirror-git` CLI
- `dvalin-cli` (`dvalin`) — CLI client for humans and coding agents (`--json` / `--ndjson`)
- `dvalin-forge` (`dvalin-worker`) — Merkle target pruner, lockfile analyzers, trust-tiered `ActionCache` & `EnvLayerCache`, sandboxed worker pool, coordinator dispatcher, optimistic batching, auto-bisect, and agent hooks
- `dvalin-git-bridge` — Streaming bidirectional Git importer and async mirror exporter
- `dvalin-sim` (`dvalin-sim`) — Deterministic local multi-agent chaos simulator and live E2E harness

---

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
