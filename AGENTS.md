# Dvalin Agent & Engineering Contract

Read this document completely before modifying any crate or file in the Dvalin workspace. These rules are mechanically enforced at compile and test time via workspace lints, `cargo-deny`, and automated `cargo metadata` boundary checks.

## 1. Core Design Tenets

1. **Open-Source First & Vendor-Neutral:** Dvalin is dual-licensed `MIT OR Apache-2.0`. Never place organization-specific or vendor-specific branding, telemetry endpoints, or proprietary assumptions in any crate name, CLI output, comment, test, or document.
2. **100% Local-First ($0 Cloud Cost):** Everything must build, test, and benchmark locally on macOS and Linux with zero external cloud dependencies.
3. **Pure-Rust Security & TLS:** Use pure-Rust `blake3`, `ed25519-dalek`, and `rustls`. `openssl-sys`, `openssl`, and `native-tls` are banned by `deny.toml`.
4. **Single Verification Gate:** No task is complete until `just check` passes cleanly with zero warnings.

## 2. Acyclic Crate Topology & Parallel Ownership Boundaries

To support concurrent development across parallel lanes without merge conflicts or circular coupling, dependencies must strictly follow this directed acyclic graph (DAG):

| Crate | Kind | Responsibility | Allowed Workspace Dependencies |
| --- | --- | --- | --- |
| `dvalin-core` | lib | Domain types, canonical Merkle trees, diff/merge, core traits | **None** (also **zero** I/O, async runtime, or network deps) |
| `dvalin-proto` | lib | Versioned RPC/streaming wire types, tokens, CLI JSON/NDJSON schemas | `dvalin-core` |
| `dvalin-cas` | lib | NVMe sharded BLAKE3 + zstd CAS, LRU cache, streaming, `ColdStore` | `dvalin-core` |
| `dvalin-store` | lib | Embedded SQLite WAL `MetadataStore`, changeset WAL, CAS refs | `dvalin-core` |
| `dvalin-workspace` | lib | Cross-platform CoW workspaces (`clonefile`, `FICLONE`, OverlayFS), `O(edited)` status | `dvalin-core` |
| `dvalin-server` | lib + `dvalind` bin | HTTP/2 + `rustls` daemon, Ed25519 auth/RBAC, server-side VCS ops | `dvalin-core`, `dvalin-proto`, `dvalin-cas`, `dvalin-store`, `dvalin-git-bridge` |
| `dvalin-cli` | lib + `dvalin` bin | Human + `--json`/NDJSON CLI client | `dvalin-core`, `dvalin-proto`, `dvalin-cas`, `dvalin-workspace` |
| `dvalin-forge` | lib | Target graph, Merkle affected pruner, Action Cache, workers, bisect, hooks | `dvalin-core`, `dvalin-proto`, `dvalin-cas`, `dvalin-store`, `dvalin-workspace` |
| `dvalin-git-bridge` | lib | Bidirectional Git importer and async mirror exporter | `dvalin-core`, `dvalin-cas`, `dvalin-store` |
| `dvalin-sim` | lib + `dvalin-sim` bin | Deterministic local chaos and multi-agent load simulator | All workspace crates |

### Strict Rules on `dvalin-core`

- `dvalin-core` has **zero** filesystem I/O, **zero** network crates, **zero** SQLite/database crates, and **zero** async runtime dependencies (`tokio`, `async-std`, `smol`, `mio`, etc.).
- `dvalin-cas`, `dvalin-store`, and `dvalin-workspace` depend **only** on `dvalin-core` — never on each other or on `dvalin-server`.

## 3. Centralized Dependencies & Toolchain

- All third-party dependency versions and features live in the root `Cargo.toml` under `[workspace.dependencies]`.
- Sub-crates must inherit versions via `dep.workspace = true` and metadata via `version.workspace = true`, `edition.workspace = true`, `rust-version.workspace = true`, `license.workspace = true`, and `authors.workspace = true`.
- Every sub-crate must include `[lints] workspace = true`.
- Toolchain is pinned in `rust-toolchain.toml`. Do not override it per crate.

## 4. Strict Lints & Error Handling

Workspace lints deny:
- `unsafe_code = "forbid"` globally (any unavoidable OS CoW syscall wrapper in later milestones must be isolated to one audited module inside `dvalin-workspace` using audited crates such as `rustix` / `reflink-copy` with explicit `SAFETY:` justifications).
- `missing_docs` on all public items.
- `clippy::all`, `clippy::pedantic`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::todo`, `clippy::unimplemented`, `clippy::dbg_macro`.

### `thiserror` vs `anyhow` Rule

- **Library crates** (`dvalin-core`, `dvalin-proto`, `dvalin-cas`, `dvalin-store`, `dvalin-workspace`, `dvalin-forge`, `dvalin-git-bridge`, and the library surface of `dvalin-server`, `dvalin-cli`, `dvalin-sim`) must use structured typed errors via `thiserror`.
- **`anyhow` is permitted ONLY in binary entrypoints** (`crates/dvalin-server/src/main.rs`, `crates/dvalin-cli/src/main.rs`, `crates/dvalin-sim/src/main.rs`), never in `src/lib.rs` or pure library crates.
- In tests, return `Result<(), Box<dyn std::error::Error>>` and use `?` instead of `.unwrap()`, `.expect()`, or `panic!()`.

## 5. Architectural Decision Record (ADR) Policy

- Any change to `dvalin-core` domain types, trait boundaries (`CasStore`, `ColdStore`, `MetadataStore`, `WorkspaceProvider`), canonical Merkle serialization format, or `dvalin-proto` wire/NDJSON schemas **requires** an ADR in `docs/adr/` (following `docs/adr/0000-template.md`) before implementation.
- Number ADRs sequentially (`0001-...`, `0002-...`).

## 6. Definition of Done

Before considering any task or ticket complete:

1. All changes respect the crate DAG and `thiserror` vs `anyhow` rules.
2. Public APIs have complete doc comments, `# Errors` sections, and runnable doc-tests where appropriate.
3. Unit, integration, and property tests cover new invariants without `unwrap`/`expect`/`panic`.
4. `just check` exits `0` cleanly with zero compiler or Clippy warnings.
