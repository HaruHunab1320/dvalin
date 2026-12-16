<img src="assets/icon.svg" width="64" height="64" alt="">

# Dvalin

**Dvalin** is an open-source, server-first source control system, instant Copy-on-Write (CoW) workspace manager, and VCS-native Merkle-cached CI engine (**The Forge**) written in pure Rust.

It is designed to run 100% locally at zero cloud cost on macOS and Linux and deploy onto a single on-premises Linux host serving dozens to hundreds of human engineers and AI coding agents.

## Architecture Overview

Dvalin unifies source control, workspace materialization, and CI scheduling around an immutable **BLAKE3 Content-Addressed Store (CAS)**:

- **`dvalin-core`**: Pure deterministic domain types, canonical Merkle trees, tree diff, 3-way merge, and storage/workspace trait boundaries (zero I/O or async runtime deps).
- **`dvalin-proto`**: Versioned v1 RPC/streaming wire types, Ed25519 capability token payloads, and stable CLI `--json`/NDJSON schemas.
- **`dvalin-cas`**: Sharded NVMe BLAKE3 + zstd object store, LRU hot cache, chunked streaming, and optional `ColdStore` tiering.
- **`dvalin-store`**: Embedded SQLite WAL `MetadataStore`, append-only changeset WAL, optimistic compare-and-swap refs, and audit log.
- **`dvalin-workspace`**: Cross-platform CoW workspaces (macOS APFS `clonefile()`, Linux `FICLONE` / OverlayFS), sparse checkouts, and `O(edited)` dirty status.
- **`dvalin-server` (`dvalind`)**: Authoritative HTTP/2 + `rustls` daemon with Ed25519 scoped capabilities and API-first checkout-free queries.
- **`dvalin-cli` (`dvalin`)**: Ergonomic CLI for humans plus deterministic `--json` / `--ndjson` modes for automation and agents.
- **`dvalin-forge`**: VCS-native CI with `dvalin.toml` target graph pruning, CAS-backed Merkle Action Cache, warm worker pool, optimistic post-merge batching, auto-bisect, and agent hooks.
- **`dvalin-git-bridge`**: Bidirectional Git importer and async push mirror.
- **`dvalin-sim`**: Deterministic local multi-agent chaos and load simulator.

## Quickstart

```sh
just check
```

See [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md) for workspace conventions, crate boundaries, and contribution guidelines.

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
