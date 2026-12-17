# ADR-0002: M6 Pilot Hardening — Security, Isolation, Storage Ownership & Forge Coordinator Wire Contracts

- **Status:** Accepted
- **Date:** 2026-12-17
- **Affected Crates:** `dvalin-core`, `dvalin-proto`, `dvalin-store`, `dvalin-cas`, `dvalin-workspace`, `dvalin-server`, `dvalin-forge`, `dvalin-cli`, `dvalin-git-bridge`, `dvalin-sim`

## Context

An adversarial pilot-readiness audit against commit `a826db2` identified 7 P0 security/isolation blockers and high-priority durability, performance, and protocol hardening gaps that must be closed before running a shadow pilot against real repositories:

1. Multi-symlink chain escapes (`a/b/c/d/up -> ../../../..` combined with `escape -> a/b/c/d/up/../../../../etc/passwd`) bypassed per-entry lexical validation, and case-insensitive filesystems lacked full tree case-folding collision checks.
2. Exponential Merkle "diamond bomb" DAGs could force quadratic/exponential tree traversal without node/depth/entry bounds.
3. Global unpartitioned CAS allowed cross-repo object existence probing and blob/tree reads (`has-many`, `get-batch`, `commit`), and `MetadataStore` lacked token revocation and per-repo CAS ownership tables.
4. `dvalin-worker` lacked a remote coordinator claim/heartbeat/complete wire contract in `dvalin-proto::v1` and persisted queue state in `dvalin-store`.
5. `CapabilityTokenPayload` needed optional `not_before_ms` (`nbf`) validation and standardized Ed25519 Proof-of-Possession (`PoP`) request headers.
6. `LocalNvmeCas::stats()` needed to report RAM-LRU hits separately from NVMe disk hits (`disk_hits`) so `dvalin-sim` reports reflect genuine storage tier behavior.
7. Linux `OverlayFS` `upperdir` opaque directory detection needed direct kernel xattr checks (`trusted.overlay.opaque` / `user.overlay.opaque`) using safe wrappers (`rustix`).

## Decision Drivers

- Maintain the strict acyclic crate DAG (`dvalin-core` has zero I/O/network/async deps; `dvalin-cas`, `dvalin-store`, `dvalin-workspace` depend only on `dvalin-core`; `dvalin-server` does not depend on `dvalin-forge`).
- Maintain global `unsafe_code = "forbid"`, `thiserror` in library crates, and backward-compatible `v1` JSON schemas (`#[serde(default)]`).
- Maintain 100% local-first `$0` execution across macOS and Linux.

## Decision

### 1. `dvalin-core` Security & Traversal Invariants

- **`dvalin-core::path`:**
  - `CanonicalPath::case_folded_key(&self) -> String` uses full Unicode lowercase (`self.0.to_lowercase()`) for collision detection across case-insensitive filesystems.
  - Export `MAX_SYMLINK_HOPS = 32`, `validate_tree_case_collisions`, and `validate_symlink_chains` to resolve multi-hop symlink chains iteratively across a full tree manifest (including case-folded matches) and reject escaping `..` traversals or symlink cycles.
- **`dvalin-core::diff`:**
  - Export `MAX_MERKLE_WALK_DEPTH = 256`, `MAX_MERKLE_WALK_NODES = 500_000`, and `MAX_MERKLE_WALK_ENTRIES = 1_000_000` and enforce them in `diff_trees`, `diff_snapshots`, and `affected_subtrees`.
- **`dvalin-core::traits` (`MetadataStore`):**
  - Add `record_repo_objects`, `repo_owns_objects`, `revoke_token`, and `is_token_revoked`.

### 2. `dvalin-proto::v1` Hardening & Forge Job Wire Contracts

- **`dvalin-proto::v1::auth`:**
  - Add optional `#[serde(default, skip_serializing_if = "Option::is_none")] pub not_before_ms: Option<i64>` to `CapabilityTokenPayload`.
  - Standardize `POP_TIMESTAMP_HEADER = "x-dvalin-pop-timestamp"`, `POP_SIGNATURE_HEADER = "x-dvalin-pop-signature"`, and `canonical_pop_signing_bytes`.
- **`dvalin-proto::v1::forge`:**
  - Freeze `v1` wire schemas (`ForgeTrustTier`, `ForgeJobStatus`, `ForgeTargetOutcome`, `ForgeJobSpec`, `ForgeJobRecord`, `ForgeJobSubmitRequest`, `ForgeJobSubmitResponse`, `ForgeJobClaimRequest`, `ForgeJobClaimResponse`, `ClaimedForgeJob`, `ForgeJobHeartbeatRequest`, `ForgeJobCompleteRequest`) for HTTP/2 coordinator <-> `dvalin-worker` dispatch.

### 3. `dvalin-store` Schema v2 & CAS/Workspace Hardening

- **`dvalin-store::migrations`:**
  - Advance `LATEST_SCHEMA_VERSION` to `2` adding `repo_objects`, `revoked_tokens`, and `forge_jobs`.
  - Implement lease-based Forge job enqueue/claim/heartbeat/complete helpers on `SqliteMetadataStore` using `dvalin-core` and standard `serde_json` types without coupling `dvalin-store` to `dvalin-proto`.
- **`dvalin-cas`:**
  - Add `disk_hits: u64` to `CasCacheStats` while preserving `hits` (RAM-LRU) and `misses` (RAM-LRU).
- **`dvalin-workspace`:**
  - Add Linux-only target dependency `rustix` (`features = ["fs"]`) for safe `getxattr` checks on `OverlayFS` `upperdir` opaque markers.

## Consequences

### Positive

- Blocks multi-symlink escapes, case-folding overwrites, diamond-DAG CPU/RAM DoS, cross-repo CAS enumeration, and token replay/reuse after revocation.
- Enables isolated, least-privilege remote `dvalin-worker` execution without sharing host `meta.db` or `dvalind` CAS filesystem paths.
- Keeps existing serialized `v1` tokens backward-compatible via `#[serde(default)]`.

### Negative / Trade-offs

- Adding `not_before_ms` requires callers explicitly constructing `CapabilityTokenPayload` struct literals to initialize `not_before_ms: None`.
- Existing SQLite databases upgrade automatically from v1 to v2 on open via `run_migrations`.

## Verification & Compatibility

- Verified across `just check` (`fmt-check`, `clippy --all-targets --all-features -- -D warnings`, `cargo deny check`, `cargo nextest run --workspace`, doc-tests, and `architecture_dag`).
- Dedicated regression tests validate symlink-chain escape rejection, diamond-DAG caps, per-repo CAS isolation, token revocation/PoP/clock hardening, and live `dvalind` <-> `dvalin-worker` job execution.
