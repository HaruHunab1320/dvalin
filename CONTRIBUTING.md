# Contributing to Dvalin

Thank you for contributing to Dvalin! Please review [AGENTS.md](AGENTS.md), our [Code of Conduct](CODE_OF_CONDUCT.md), and our [Security Policy](SECURITY.md) before opening a pull request or creating a changeset.

## Prerequisites

- Rust toolchain pinned by `rust-toolchain.toml` (managed automatically by `rustup`)
- [`just`](https://just.systems) command runner
- [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) for license, advisory, and dependency policy checks
- [`cargo-nextest`](https://nexte.st) for fast deterministic test execution

## Local Setup

```sh
git clone https://github.com/HaruHunab1320/dvalin.git
cd dvalin
just check
```

Everything builds and tests 100% locally with zero cloud accounts or external services required.

## Coding Standards

- **Formatting:** Always run `just fmt` (`rustfmt.toml` configuration).
- **Lints:** Zero warnings under `cargo clippy --workspace --all-targets --all-features -- -D warnings`. All workspace lints (`clippy::pedantic`, `missing_docs`, `unwrap_used`, `expect_used`, `panic`, `unsafe_code = "forbid"`) are enforced.
- **Error Handling:** Define typed errors with `thiserror` in library code. Reserve `anyhow` strictly for binary entrypoints (`dvalind`, `dvalin`, `dvalin-sim`).
- **Dependencies:** Declare third-party crates once in root `Cargo.toml` under `[workspace.dependencies]` and consume them with `workspace = true`. Pure-Rust crypto/TLS only (`blake3`, `ed25519-dalek`, `rustls`); never introduce C OpenSSL dependencies.
- **Crate Boundaries:** Keep `dvalin-core` pure (no I/O, network, or async runtime) and keep storage/workspace crates independent of one another.

## Testing Pyramid

1. **Doc-tests & Unit Tests:** Document invariants on public traits/types and verify edge cases cleanly without panicking assertions.
2. **Property Tests (`proptest`):** Verify algebraic invariants for canonical Merkle trees, CAS round-trips, and deterministic 3-way merges.
3. **Architecture & Supply-Chain Gates:** `just check` enforces formatting, Clippy, `cargo deny check`, `cargo nextest run`, doc-tests, and automated `cargo metadata` crate-boundary verification.

## Architectural Decision Records (ADRs)

Changes affecting `dvalin-core` data models, trait interfaces, Merkle encodings, or `dvalin-proto` wire/CLI schemas require an accepted ADR in [docs/adr/](docs/adr/README.md) using [docs/adr/0000-template.md](docs/adr/0000-template.md) before implementation begins.

## Licensing

By contributing to Dvalin, you agree that your contributions will be dual-licensed under the terms of both the [MIT License](LICENSE-MIT) and the [Apache License, Version 2.0](LICENSE-APACHE).
