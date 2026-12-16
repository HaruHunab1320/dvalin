# Security Policy & Threat Model

Dvalin is an open-source (`MIT OR Apache-2.0`) source control system, Copy-on-Write (CoW) workspace manager, and VCS-native CI engine (**The Forge**). This document defines our vulnerability disclosure policy alongside the threat model and security controls implemented across the workspace.

## Supported Versions

| Release Series | Security Support |
| --- | --- |
| `0.1.x` (`main`) | Active security fixes |

## Reporting a Vulnerability

Please **do not** disclose undisclosed security vulnerabilities in public issues, discussions, or pull requests.

To report a security issue privately:

1. **GitHub Security Advisories (Preferred):** Use the repository's **Security -> Advisories -> Report a vulnerability** workflow to open a private advisory with maintainers.
2. **Private Maintainer Contact:** If GitHub Security Advisories are unavailable, contact the repository maintainers privately using the security contact listed in the repository's maintainer metadata.

When reporting an issue, please include:

- Affected crate(s), binary (`dvalind`, `dvalin`, `dvalin-worker`, `dvalin-sim`), and commit SHA or version.
- Minimal reproduction steps, proof-of-concept inputs, or failing test case.
- Potential impact (e.g., capability bypass, path traversal, CAS integrity bypass, sandbox escape, denial of service).

Maintainers aim to acknowledge private reports within **72 hours**, provide an initial triage assessment within **7 days**, and coordinate a public fix and advisory once a patch is verified by `just check`.

---

## Threat Model & Trust Boundaries

Dvalin is designed for self-hosted and local-first operation serving human engineers and autonomous coding agents over a single authoritative control plane (`dvalind`).

### Security Assets & Trust Boundaries

| Boundary / Asset | Threat Actors | Core Security Invariant |
| --- | --- | --- |
| `dvalind` HTTP/2 control plane & `SQLite` WAL (`dvalin-server`, `dvalin-store`) | Unauthenticated network peers; over-privileged or expired tokens; compromised sub-agents | Fail-closed Ed25519 authentication, repo/permission/path-prefix RBAC, and append-only audit logging |
| `BLAKE3` Content-Addressed Store (`dvalin-cas`) | Corrupted storage media; tampered cold-tier objects; malformed upload streams | Domain-separated BLAKE3 digests verified on write and read (`strict_read_verify = true`) |
| Host CoW Workspaces & Artifact Hydration (`dvalin-workspace`, `dvalin-forge::action_cache`) | Malicious repository trees or cached build outputs containing `..`, absolute paths, or escaping symlinks | `CanonicalPath` invariants on parse and serde deserialize, symlink escape rejection, non-symlinked parent traversal |
| Forge Sandbox & Agent Hooks (`dvalin-forge::sandbox`, `dvalin-forge::hooks`) | Untrusted build scripts; ambient host secret leakage; rogue AI hook responses | `env_clear()` + allowlists, process-group kill on timeout, bounded payloads, and `CapabilityScope` patch gating |
| Dependency & Memory Safety (`Cargo.toml`, `deny.toml`) | Memory corruption vulnerabilities; C TLS/crypto CVEs; unauthorized license or registry drift | Global `unsafe_code = "forbid"`, pure-Rust crypto/TLS (`ring`/`rustls`/`blake3`/`ed25519-dalek`), `cargo-deny` |

---

## Implemented Security Controls

### 1. Authentication & Least-Privilege Capability RBAC

- **Cryptographic Identity & Signed Tokens (`dvalin-server::auth`, `dvalin-proto::v1::auth`):**
  - Requests to `/v1/...` endpoints (except the unauthenticated `/v1/health` readiness probe) pass through the `VerifiedToken` extractor before JSON request bodies are deserialized (`MAX_REQUEST_BODY_BYTES = 64 MiB`).
  - Tokens carry a versioned `CapabilityTokenPayload` (`PROTOCOL_VERSION = 1`) signed with `ed25519-dalek` over `serde_json::to_vec(&payload)` and verified via `VerifyingKey::verify_strict`.
  - `AuthVerifier::verify_token_at` enforces:
    - `token.version == 1`
    - non-empty `token_id`
    - valid time window (`expires_at_ms >= issued_at_ms` and `now_ms <= expires_at_ms`)
    - signature verification against registered unbound `trusted_issuers` or issuer-bound `bound_issuers` keys.
- **Repository, Permission, and Path-Prefix Scoping (`dvalin-core::capability`):**
  - `CapabilityScope` binds every token to a single `RepoId`, a set of `Permission` variants (`Read`, `Write`, `Land`, `Worker`, `Admin`), and optional `path_prefixes: Vec<CanonicalPath>`.
  - `CapabilityScope::allows(repo, permission, path)` enforces:
    1. Exact repository match (`self.repo == repo`). Even `Permission::Admin` never crosses repository boundaries.
    2. Explicit permission check (or `Permission::Admin` within the bound repository).
    3. Segment-aware prefix matching via `CanonicalPath::starts_with_prefix` (for example, prefix `crates/dvalin-cas` allows `crates/dvalin-cas/src/lib.rs` and rejects `crates/dvalin-cas2/src/lib.rs`).
    4. Path-level enforcement on `/v1/vcs/commit` (per `PathDelta`), `/v1/query/read`, `/v1/query/blame`, `/v1/query/tree`, and `/v1/query/diff`.
- **Append-Only Audit Trail (`dvalin-server::audit`, `dvalin-store`):**
  - Every authorized read/mutation and every authentication/authorization failure persists a timestamped `AuditEvent` row in the `SQLite` `audit_log` table.
  - `401 Unauthorized` rejections log `auth.unauthenticated` (missing/malformed `Authorization` header, expired token, untrusted issuer, or invalid signature); `403 Forbidden` rejections log `auth.denied` with route, token ID, claimed/target repo, permission, and path.
- **Keypair Hygiene (`dvalin-cli::keys`, `dvalin-server::auth`):**
  - `dvalin auth keygen` generates 32-byte CSPRNG `Ed25519` keys via `SysRng` and writes keypair files atomically using `OpenOptions::create_new(true)` with `0o600` permissions on Unix.
  - `Ed25519Keypair` and `S3ColdStoreConfig` redact secret fields in `Debug` formatting.

### 2. Transport & Supply-Chain Security

- **Pure-Rust TLS (`dvalin-server::tls`, `dvalin-cli::client`):**
  - `dvalind` serves HTTP/2 and HTTP/1.1 (`ALPN ["h2", "http/1.1"]`) over `tokio-rustls` backed by `rustls` (`ring` crypto provider).
  - `dvalind tls-init` generates local X.509 certificates and PKCS#8 private keys using `rcgen`. `dvalind serve` enables TLS by default (auto-generating an ephemeral localhost self-signed cert when `--tls-cert`/`--tls-key` are omitted unless `--insecure-http` is explicitly supplied for loopback development).
  - `DvalinClient` uses `reqwest` with `rustls-tls-native-roots` and supports pinning custom CA certificates via `--ca-cert` / `DVALIN_CA_CERT`.
  - `S3ColdStore` signs cold-tier object requests using pure-Rust AWS SigV4 (`sha2` + `hmac`) over `rustls`.
- **Banned C TLS/Crypto & Registry Policy (`deny.toml`):**
  - `cargo deny check` (gated in `just check`) explicitly bans `openssl-sys`, `openssl`, and `native-tls`, rejects yanked crates, wildcards, unknown registries, and unknown Git sources, and enforces permissive OSI-approved licenses.

### 3. Content Integrity & Domain-Separated Hashing

- **Domain-Separated `BLAKE3` Identifiers (`dvalin-core::hash`):**
  - Distinct null-terminated domain prefixes prevent cross-object hash confusion across identical byte sequences:
    - `BlobId`: `BLAKE3("dvalin:blob:v1\0" || raw_file_bytes)`
    - `TreeId`: `BLAKE3("dvalin:tree:v1\0" || canonical_tree_bytes)` (`DVTR\x00\x01`)
    - `ChangesetId`: `BLAKE3("dvalin:changeset:v1\0" || canonical_changeset_bytes)` (`DVCS\x00\x01`)
    - `ActionKey`: `BLAKE3("dvalin:action:v1\0" || canonical_action_inputs)` (and `target-input:v1\0` subdomain in `dvalin-forge::prune`)
  - Tree and changeset encodings use big-endian length-prefixed framing and strictly sorted `BTreeMap` entries so digests are deterministic and collision-resistant across serialization boundaries.
- **Verified CAS Storage & Cold Tiering (`dvalin-cas`):**
  - `LocalCasConfig` enables `strict_read_verify = true` by default, verifying streaming `BLAKE3` digests on `get_blob`, `get_tree`, `get_compressed_object`, `StreamingBlobReader`, `StreamingBlobWriter::finish`, and `put_compressed_object`.
  - Writes use atomic `NamedTempFile` + `sync_all()` + `persist_noclobber()` into `<root>/tmp` before moving into `<root>/blobs/<ab>/<cd>/` or `<root>/trees/<ab>/<cd>/`.
  - `TieredCas` verifies objects retrieved from `ColdStore` (`MemoryColdStore`, `FsColdStore`, `S3ColdStore`) against their expected `ObjectId` before persisting to local NVMe.
  - `dvalind` (`persist_verified_object` and `SqliteMetadataStore::append_changeset`) recomputes object digests and verifies `Changeset::verify_id()` prior to persistence.

### 4. Filesystem Containment, Symlink Hardening & Memory Safety

- **Zero `unsafe` Code:**
  - `[workspace.lints.rust] unsafe_code = "forbid"` applies across every crate in the workspace, paired with strict `clippy::pedantic`, `unwrap_used`, `expect_used`, and `panic` denials.
- **`CanonicalPath` Enforcement (`dvalin-core::path`):**
  - Validated both at construction (`CanonicalPath::parse`) and during `serde::Deserialize` so untrusted JSON/wire payloads cannot smuggle invalid paths past API boundaries.
  - Enforces UTF-8, `/` separators, total path length `1..=4096` bytes, segment length `1..=255` bytes, and rejects empty strings, leading/trailing `/`, `//`, `.`, `..`, `\`, NUL (`\0`), and ASCII control bytes (`0x00..=0x1F`, `0x7F`).
  - `case_folded_key()` enables detection of case-collision ambiguities on case-insensitive host filesystems (such as macOS APFS).
- **Symlink Escape Prevention (`validate_symlink_target`):**
  - Enforced during CAS tree projection (`dvalin-workspace::projection`), CLI commit (`dvalin-cli::commands`), and Forge Action Cache collection/hydration (`dvalin-forge::action_cache`).
  - Rejects empty targets, `> 4096` bytes, segments `> 255` bytes, NUL/control bytes, absolute `/` or `\` paths, Windows drive prefixes (`C:`), and relative `..` traversals whose depth drops below the repository/workspace root.
- **Symlink-Safe Scans & Artifact Hydration:**
  - `dvalin-workspace::status` uses `fs::symlink_metadata` (`lstat` / `AT_SYMLINK_NOFOLLOW` semantics) so workspace symlinks are never dereferenced during dirty scanning.
  - `ActionCache::record_execution` rejects traversal patterns in `declared_outputs`, rejects intermediate symlink directories via `fs::symlink_metadata`, walks output directories with `WalkDir::follow_links(false)`, and validates recorded symlinks.
  - `ActionCache::hydrate_artifacts` walks every ancestor directory via `ensure_safe_dir_tree` using `fs::symlink_metadata` to abort on pre-existing symlinked directories, verifies CAS blob sizes against `TreeEntry` metadata, stages outputs via `OpenOptions::create_new(true)` (`O_EXCL | O_CREAT`), and publishes atomically with `fs::rename` so pre-existing leaf symlinks are replaced rather than followed.
- **Tree DAG Cycle & Depth Guards:**
  - `ProjectionCache`, `ActionCache`, `BisectEngine`, and `dvalin-server` track active ancestor `TreeId` sets and enforce depth limits (`MAX_TREE_DEPTH = 256` on projection/hydration) to reject cyclic or pathological Merkle DAGs.

### 5. CI Sandbox Isolation & AI Agent Hook Containment

- **Sandboxed Command Execution (`dvalin-forge::sandbox`):**
  - `SandboxRunner` executes target commands and CLI agent hooks via `Command::env_clear()`, binding `stdin` to `Stdio::null()` and populating only keys explicitly named in `env_allowlist` or `extra_env` (rejecting keys containing `=` or `\0`).
  - Subprocesses run in an isolated Unix process group (`process_group(0)`) with `kill_on_drop(true)`. On timeout (`DEFAULT_SANDBOX_TIMEOUT = 60s`) or cooperative `CancelToken`, `terminate_and_reap` signals `SIGKILL` to `-<pgid>` and reaps the child.
  - Captured `stdout` and `stderr` are bounded (`DEFAULT_MAX_OUTPUT_BYTES = 16 MiB` for builds, `max_response_bytes + 1` for CLI hooks) while draining excess pipe data cleanly to `EOF`.
  - On Linux, `SandboxIsolation::LinuxNamespaceCgroup` wraps executions in unprivileged namespaces (`unshare --user --map-root-user --pid --fork --ipc --uts`) and applies `cgroups v2` `memory.max` / `cpu.max` limits when permitted by the host, falling back cleanly to `HostProcess` (`env_clear()` + `process_group(0)`) when unprivileged. On macOS, `MacOsIsolatedSubprocess` isolates subprocesses with cleared environments and process groups.
- **Hardened Agent Hook Dispatch (`dvalin-forge::hooks`):**
  - `HookDispatcher` decouples Forge conflict resolution and failure triage from any specific AI provider using versioned (`HOOK_SCHEMA_VERSION = 1`) JSON contracts.
  - **CLI Subprocess Hooks (`HookTransport::CliSubprocess`):** Execute inside `SandboxRunner` with `env_clear()` and `Stdio::null()`. Payloads are written to a unique `create_new(true)` `0o600` temp file (inside an `0o700` ephemeral directory when `working_dir` is unset), exposed via `DVALIN_HOOK_PAYLOAD_FILE` and `{payload_file}`, and deleted immediately by RAII `TempPayloadGuard` on drop.
  - **HTTP Webhook Hooks (`HookTransport::HttpWebhook`):** Validate `http://`/`https://` URLs, enforce per-attempt timeouts (`DEFAULT_HOOK_TIMEOUT = 30s`), enforce bounded retries (`DEFAULT_HOOK_MAX_RETRIES = 2`), and enforce bounded streaming reads (`DEFAULT_MAX_HOOK_RESPONSE_BYTES = 1 MiB`) checking both `Content-Length` and incremental chunk totals.
  - **Least-Privilege Patch Gating & Fail-Safe Downgrade:** `validate_conflict_response` and `validate_triage_response` enforce `schema_version == 1`, reject empty or duplicate patches, validate `CanonicalPath` on every patch, require `Permission::Write` (or `Admin`) on `repo_id` and path prefix in `payload.capability_scope`, and (under `strict_capability_check = true`) require conflict-resolution patches to target `conflicted_paths` unless explicitly listed in `capability_scope.path_prefixes`. Timeouts, oversized responses, malformed JSON, or capability violations never apply partial edits and instead downgrade cleanly to `HookOutcome::Fallback` (`Reject` for conflicts, `Escalate` for triage).

---

## Verification Gates

Security and boundary invariants are continuously tested via:

- `just check`: formatting (`cargo fmt --check`), zero-warning `clippy --pedantic` + `unsafe_code = "forbid"`, supply-chain & license policy (`cargo deny check`), unit/integration/property tests (`cargo nextest run --workspace`), doc-tests, and `tests/architecture_dag.rs`.
- Fuzz targets under `fuzz/` (`fuzz_canonical_path`, `fuzz_tree_decode`, `fuzz_merge_lines`).
