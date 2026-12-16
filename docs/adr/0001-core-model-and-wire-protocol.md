# ADR-0001: Core Domain Model, Storage/Workspace Traits, and v1 Wire Protocol

- **Status:** Accepted
- **Date:** 2026-12-16
- **Affected Crates:** `dvalin-core`, `dvalin-proto`

## Context

Dvalin unifies source control, instant Copy-on-Write (CoW) workspaces, and VCS-native Merkle-cached CI (**The Forge**) around an immutable BLAKE3 Content-Addressed Store (CAS) and an authoritative server control plane.

Before launching concurrent implementation across four independent M1 lanes (`dvalin-core`, `dvalin-cas`, `dvalin-store`, and `dvalin-workspace`) and downstream M2+ crates (`dvalin-server`, `dvalin-cli`, `dvalin-forge`, `dvalin-git-bridge`, `dvalin-sim`), we must freeze:
1. Canonical content-addressing and path invariants.
2. Append-only changeset WAL and optimistic compare-and-swap (CAS) ref semantics.
3. Scoped capability authorization semantics.
4. Dyn-compatible trait boundaries (`CasStore`, `ColdStore`, `MetadataStore`, `WorkspaceProvider`).
5. Versioned v1 wire RPC/streaming payloads and stable `--json`/NDJSON CLI schemas.

## Decision Drivers

- **Determinism:** Bit-identical `BlobId`, `TreeId`, and `ChangesetId` across platforms and insertion orders.
- **Parallel Lane Isolation:** Storage and workspace crates (`dvalin-cas`, `dvalin-store`, `dvalin-workspace`) share only `dvalin-core` traits and types.
- **Pure `dvalin-core`:** Zero filesystem I/O, zero network dependencies, and zero async runtime crates inside `dvalin-core`.
- **Security by Construction:** Path traversal rejection enforced inside `CanonicalPath` (including during deserialization), domain-separated BLAKE3 digests, and least-privilege capability scopes.
- **Ergonomic Automation:** Deterministic `--json` and streaming `--ndjson` output contracts alongside human-readable CLI output.

## Decision

### 1. Domain-Separated BLAKE3 Object Identities (`dvalin-core::hash`)

All primary object identifiers are 32-byte BLAKE3 digests serialized externally as 64-character lowercase hexadecimal strings (`Display`, `FromStr`, and `serde`):

- `BlobId`: `BLAKE3("dvalin:blob:v1\0" || raw_file_bytes)`
- `TreeId`: `BLAKE3("dvalin:tree:v1\0" || canonical_tree_bytes)`
- `ChangesetId`: `BLAKE3("dvalin:changeset:v1\0" || canonical_changeset_bytes)`
- Reserved for M3 Action Cache: `"dvalin:action:v1\0"` (`ACTION_DOMAIN_PREFIX`)

Domain separation guarantees that a blob, tree, changeset, or action key can never collide even if raw payloads share identical byte sequences.

### 2. Canonical Relative Paths (`dvalin-core::path`)

`CanonicalPath` represents a validated repository-relative path with strict invariants checked on construction **and** `serde::Deserialize`:

- Valid UTF-8, `/` segment separator, total length `1..=4096` bytes.
- Must not start or end with `/`, and must not contain empty segments (`//`) or backslashes (`\`).
- Each segment has length `1..=255` bytes, is never `.` or `..`, and contains no NUL (`\0`) or ASCII control bytes (`0x00..=0x1F`, `0x7F`).
- Provides `case_folded_key()` (ASCII lowercase) so trees and workspaces can detect case-collision ambiguities on case-insensitive host filesystems (e.g., macOS APFS).

### 3. Canonical Merkle Tree Binary Format (`dvalin-core::tree`)

A `Tree` maps entry names (`String` validated by `validate_segment`) in a `BTreeMap<String, TreeEntry>` (strict UTF-8 byte order). Each `TreeEntry` carries a `FileMode` and `EntryKind`:

- `FileMode::Regular` (`0o100_644`) with `EntryKind::Blob { id: BlobId, size: u64 }`
- `FileMode::Executable` (`0o100_755`) with `EntryKind::Blob { id: BlobId, size: u64 }`
- `FileMode::Directory` (`0o040_000`) with `EntryKind::Tree { id: TreeId }`
- `FileMode::Symlink` (`0o120_000`) with `EntryKind::Symlink { target: BlobId }`

Canonical binary serialization (`Tree::canonical_bytes`) uses big-endian fixed integers:
1. 6-byte magic/version header: `b"DVTR\x00\x01"`
2. `u32` big-endian entry count
3. For each entry in sorted `BTreeMap` order:
   - `u16` big-endian byte length of `name` followed by `name` UTF-8 bytes
   - `u32` big-endian `FileMode`
   - `u8` kind tag (`0x01` = Blob: 32-byte `BlobId` + `u64` BE size; `0x02` = Tree: 32-byte `TreeId`; `0x03` = Symlink: 32-byte `BlobId` target)

### 4. Append-Only Changeset WAL & Optimistic Ref Semantics (`dvalin-core::changeset`)

- `Changeset` stores `repo`, `parents`, `tree`, `author`, `timestamp_ms`, `message`, sorted unique `deltas: Vec<PathDelta>`, and `metadata: BTreeMap<String, String>`.
- `ChangesetId` is derived deterministically from `ChangesetBody::canonical_bytes()` prefixed by `b"DVCS\x00\x01"` using big-endian length-prefixed framing.
- Persisted changesets receive a monotonically increasing `WalSeq(u64)` in `MetadataStore::append_changeset`.
- Ref head updates use `MetadataStore::compare_and_swap_ref(repo, name, expected, new_target, updated_at_ms)`, returning `CasRefOutcome::Updated(RefRecord)` or `CasRefOutcome::Conflict { current }`.
- Active workspaces and security-relevant mutations are tracked via `WorkspaceLease` and append-only `AuditEvent` records.

### 5. Scoped Capabilities (`dvalin-core::capability`)

`CapabilityScope` restricts an Ed25519-authenticated identity to:
- A single `RepoId`.
- A `BTreeSet<Permission>` (`Read`, `Write`, `Land`, `Worker`, `Admin`).
- Optional `path_prefixes: Vec<CanonicalPath>`.

Evaluation (`CapabilityScope::allows(repo, permission, path)`):
1. `repo` must match `self.repo`.
2. `Permission::Admin` satisfies all permission and path checks within `self.repo`.
3. Otherwise `permission` must be present in `self.permissions`, and if `path_prefixes` is non-empty, `path` must be `Some(p)` where `p.starts_with_prefix(prefix)` for at least one allowed prefix.

### 6. Async/Sync Trait Boundaries (`dvalin-core::traits`)

`dvalin-core` uses `#[async_trait]` (`Send + Sync`, dyn-compatible) without pulling in any async runtime:
- `CasStore`: blob/tree read, write, existence checks, and batched `has_many`.
- `ColdStore`: object-tier `put_object`, `get_object`, `head_object`, `delete_object`.
- `MetadataStore`: append-only changeset WAL, history/blame queries, optimistic CAS refs, workspace leases, and append-only audit log.
- `WorkspaceProvider`: `materialize(request, &dyn CasStore)`, `O(edited)` `status(handle, &dyn CasStore)`, `destroy`, and `backend_kind`.

### 7. Versioned Wire Protocol & CLI Schemas (`dvalin-proto::v1`)

- `PROTOCOL_VERSION = 1` (`WireVersion::V1`), corresponding to HTTP/2 `/v1/...` routes.
- **Auth (`v1::auth`):** `CapabilityTokenPayload` + `SignedCapabilityToken` carrying raw Ed25519 public key bytes (32 bytes), signature bytes (64 bytes), issuer/subject `ActorId`, token ID, issuance/expiry timestamps (`i64` epoch ms), and `CapabilityScope`.
- **CAS Streaming (`v1::cas`):** `HasManyRequest`/`HasManyResponse` for missing-hash negotiation and `CasStreamFrame` (`Header`, `Chunk`, `EndOfObject`, `Done`) for bounded-memory zstd/raw streaming over HTTP/2 bodies.
- **VCS Control Plane (`v1::vcs`):** `CommitRequest`/`CommitResponse`, `MergeRequest`/`MergeResponse`, `RebaseRequest`, `LandRequest`/`LandResponse`, and structured `PathConflict` + `MergeConflictHunk` payloads for both humans and automated conflict-resolution agents.
- **Checkout-Free Queries (`v1::query`):** `ReadFile`, `ListTree`, `DiffChangesets`, `LogHistory`, `BlamePath`, and `AffectedPaths` (returning changed `TreeId`s for CI pruning without local checkouts).
- **CLI Output (`v1::cli`) & Errors (`v1::error`):** `CliExitCode` (`0` success, `2` usage/validation, `3` conflict, `4` auth, `5` not-found, `6` network/storage), `CliJsonEnvelope<T>`, `NdjsonEvent`, and structured `ApiError` (`ApiErrorCode`).

## Consequences

### Positive
- All 4 M1 parallel lanes (`dvalin-core` algorithms, `dvalin-cas`, `dvalin-store`, `dvalin-workspace`) can proceed simultaneously against stable, compiled trait and wire contracts.
- Wire payloads and paths reject malformed inputs at deserialization boundaries rather than downstream in storage or workspace layers.
- Binary canonical formats enable exact cross-platform reproducibility and straightforward `cargo-fuzz` / `proptest` verification.

### Negative / Trade-offs
- Adding new fields to binary `Tree` or `Changeset` canonical encodings in future versions requires bumping the `DVTR`/`DVCS` header version bytes and adding a new ADR.
- Using `#[async_trait]` boxes returned futures on dynamic trait dispatch; this trade-off preserves dyn-compatibility (`&dyn CasStore`) across independent crates with negligible overhead compared to NVMe/SQLite/network I/O.

## Verification & Compatibility

- `dvalin-core` unit tests and doc-tests verify domain separation, `CanonicalPath` rejection of traversal/NUL/control/backslash inputs (including via `serde_json` deserialization), deterministic `Tree` hashing independent of insertion order, `ChangesetId` stability, `CapabilityScope` prefix gating, and trait object-safety (`&dyn CasStore`, `&dyn ColdStore`, `&dyn MetadataStore`, `&dyn WorkspaceProvider`).
- `dvalin-proto` integration tests verify JSON serialization round-trips for every `v1` request, response, token, conflict, and CLI NDJSON/JSON envelope variant.
- `tests/architecture_dag.rs` guarantees `dvalin-core` remains free of I/O, network, and async runtime crates.
