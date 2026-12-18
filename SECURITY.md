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
  - Requests to `/v1/...` endpoints (except the unauthenticated `/v1/health` readiness probe; `/metrics` requires `Permission::Worker` or `Permission::Admin`) pass through the `VerifiedToken` extractor before JSON request bodies are deserialized (`MAX_REQUEST_BODY_BYTES = 64 MiB`).
  - Tokens carry a versioned `CapabilityTokenPayload` (`PROTOCOL_VERSION = 1`) signed with `ed25519-dalek` over `serde_json::to_vec(&payload)` and verified via `VerifyingKey::verify_strict`.
  - `AuthVerifier::verify_token_at` enforces:
    - `token.version == 1`, non-empty `token_id`, and fail-closed `checked_epoch_ms`
    - valid time window (`issued_at_ms`, optional `not_before_ms`, `expires_at_ms >= issued_at_ms`, `now_ms <= expires_at_ms`)
    - revocation checks against SQLite `revoked_tokens` (`POST /v1/auth/revoke` and `dvalind revoke-token`)
    - optional Ed25519 Proof-of-Possession (`PoP`) request headers (`x-dvalin-pop-*`) preventing bearer replay
    - signature verification against registered unbound `trusted_issuers` or issuer-bound `bound_issuers` keys.
- **Repository, Permission, Tenant & Author Scoping (`dvalin-core::capability`, `dvalin-server::vcs`, `dvalin-store`):**
  - `CapabilityScope` binds every token to a single `RepoId`, a set of `Permission` variants (`Read`, `Write`, `Land`, `Worker`, `Admin`), and optional `path_prefixes: Vec<CanonicalPath>`.
  - `CapabilityScope::allows(repo, permission, path)` enforces exact `repo` equality, explicit permission matching, and segment-aware prefix checks (`CanonicalPath::starts_with_prefix`).
  - `SQLite` `repo_objects` isolates per-repo CAS ownership (`repo_owns_objects` enforced on `/v1/cas/has-many`, `/v1/cas/get-batch`, and `/v1/vcs/commit`).
  - `POST /v1/vcs/commit` ignores untrusted client `deltas`, computes `server_deltas` authoritatively via `diff_trees`, verifies leaf `BlobId`s exist, and requires `req.author == token.subject` unless `Permission::Admin` is held.
- **Append-Only Audit Trail (`dvalin-server::audit`, `dvalin-store`):**
  - Every authorized read/mutation and every authentication/authorization failure persists a timestamped `AuditEvent` row in the `SQLite` `audit_log` table.
  - `401 Unauthorized` rejections log `auth.unauthenticated` (missing/malformed `Authorization` header, expired token, untrusted issuer, or invalid signature); `403 Forbidden` rejections log `auth.denied` with route, token ID, claimed/target repo, permission, and path.
- **Keypair Hygiene (`dvalin-cli::keys`, `dvalin-server::auth`):**
  - `dvalin auth keygen` generates 32-byte CSPRNG `Ed25519` keys via `SysRng` and writes keypair files atomically using `OpenOptions::create_new(true)` with `0o600` permissions on Unix.
  - `Ed25519Keypair` and `S3ColdStoreConfig` redact secret fields in `Debug` formatting.

### 2. Transport & Supply-Chain Security

- **Pure-Rust TLS & mTLS (`dvalin-server::tls`, `dvalin-cli::client`):**
  - `dvalind` serves HTTP/2 and HTTP/1.1 (`ALPN ["h2", "http/1.1"]`) over `tokio-rustls` backed by `rustls` (`ring` crypto provider), with connection semaphore bounds, TLS/HTTP2 timeouts, transient accept backoff, and optional client-certificate mutual TLS (`--tls-client-ca`).
  - `dvalind tls-init` writes key material with `0o600` permissions; `dvalind serve` rejects non-loopback `--insecure-http` and partial TLS configurations fail-closed.
  - `DvalinClient` uses `reqwest` with `rustls-tls-native-roots`, `.no_proxy()` on loopback addresses, `--ca-cert` / `DVALIN_CA_CERT` pinning, and redacted token `Debug` formatting.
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
- **Symlink Chain & Case-Collision Prevention (`validate_symlink_chains`, `validate_tree_case_collisions`):**
  - Enforced during CAS tree projection (`dvalin-workspace::projection`), server commit (`dvalin-server::vcs`), CLI commit (`dvalin-cli::commands`), Forge `ActionCache` collection/hydration (`dvalin-forge::action_cache`), and `EnvLayerCache` (`validate_dir_symlink_containment`).
  - Rejects escaping symlinks, multi-hop symlink chain escapes (`MAX_SYMLINK_HOPS = 32`), symlink cycles, and Unicode `case_folded_key()` collisions before writing to disk.
- **Symlink-Safe Scans & Artifact Hydration:**
  - `dvalin-workspace::status` uses `fs::symlink_metadata` (`lstat` / `AT_SYMLINK_NOFOLLOW` semantics), `DVWSIDX\t2` `(ino, ctime_ns, mode_exec, blob_id)` + racy-stat `BLAKE3` re-hashing, `OverlayFS` opaque xattrs, and confines `destination_hint` inside `workspaces_root`.
  - `ActionCache::record_execution` rejects traversal patterns in `declared_outputs`, rejects intermediate symlink directories via `fs::symlink_metadata`, walks output directories with `WalkDir::follow_links(false)`, and validates recorded symlinks.
  - `ActionCache::hydrate_artifacts` walks every ancestor directory via `ensure_safe_dir_tree` using `fs::symlink_metadata` to abort on pre-existing symlinked directories, verifies CAS blob sizes against `TreeEntry` metadata, stages outputs via `OpenOptions::create_new(true)` (`O_EXCL | O_CREAT`), and publishes atomically with `fs::rename` so pre-existing leaf symlinks are replaced rather than followed.
- **Merkle DAG & Request DoS Caps:**
  - `ProjectionCache`, `ActionCache`, `BisectEngine`, and `dvalin-server` enforce `MAX_MERKLE_WALK_DEPTH = 256`, `MAX_MERKLE_WALK_NODES = 500_000`, `MAX_MERKLE_WALK_ENTRIES = 1_000_000`, bounded `zstd` `Decoder::take(max_decompressed_bytes)`, and explicit request caps (`MAX_HAS_MANY_IDS`, `MAX_GET_BATCH_IDS`, `MAX_PUT_BATCH_OBJECTS`, `MAX_READ_FILE_BYTES`, `MAX_LOG_LIMIT`, `MAX_BLAME_LIMIT`, `MAX_LCA_DEPTH`, `MAX_REBASE_COMMITS`).

### 5. CI Sandbox Isolation & AI Agent Hook Containment

- **Sandboxed Command Execution & Worker OS Isolation (`dvalin-forge::sandbox`, `dvalin-forge::worker`, `deploy/`):**
  - `SandboxRunner` executes target commands and CLI agent hooks via `Command::env_clear()`, binding `stdin` to `Stdio::null()` and intersecting allowed keys strictly against `DEFAULT_OPERATOR_ENV_CEILING` (`dvalin-worker` also strips ambient `AWS_*`, `GITHUB_TOKEN`, `GH_TOKEN`, `DVALIN_TOKEN`, `*SECRET*`, `*PASSWORD*`, `*PRIVATE_KEY*`, and `*API_KEY*` variables at startup).
  - Subprocesses run in an isolated Unix process group (`process_group(0)`) with `kill_on_drop(true)`. On timeout (`DEFAULT_SANDBOX_TIMEOUT = 60s`) or cooperative `CancelToken`, `terminate_and_reap` signals `kill -s KILL -- -<pgid>` (guarding `pgid <= 1` for `procps-ng` compatibility) and reaps the child.
  - On Linux, `SandboxRunner` wraps executions via `unshare --net --mount --mount-proc --kill-child`, `pivot_root`, `umount -l /.old_root`, `unset PWD OLDPWD`, and `cgroups v2` attachment (`attach_linux_cgroup`, `memory.max` / `cpu.max`), failing closed when `require_isolation = true`. Production systemd units isolate `dvalin-worker` under `dvalin-worker:dvalin-worker` with `InaccessiblePaths=/var/lib/dvalin /etc/dvalin/keys /etc/dvalin/tls`.
- **Trust-Tiered Cache Partitioning (`dvalin-forge::action_cache`, `dvalin-forge::env_layer`):**
  - `ActionCache` and `EnvLayerCache` partition storage into `main/` (`CacheTrustTier::Main`) and `pr/` (`CacheTrustTier::PullRequest`). Pull-request jobs may read from `main/` read-only on exact key match (`env_layer_key` + `importer_dep_digest` + `target_os/arch/abi` + `declared_outputs`) but can never write into or poison `main/`.
- **Hardened Agent Hook Dispatch (`dvalin-forge::hooks`):**
  - `HookDispatcher` executes `CliSubprocess` hooks inside `SandboxRunner` in an ephemeral temp directory, passes payloads via `DVALIN_HOOK_PAYLOAD_FILE` (`0o600` temp file with RAII cleanup, rejecting `{payload_file}` CLI argument interpolation), and enforces capability patch scoping.
  - `HttpWebhook` hooks require HTTPS by default, disable HTTP redirects (`.redirect(Policy::none())`) and ambient proxies (`.no_proxy()`), pin DNS and block private/loopback/IMDS/ULA IP ranges against SSRF, redact HTTP error response bodies, and cap retries (`5`) and payloads (`4 MiB`).
  - Timeouts, oversized responses, malformed JSON, or capability violations never apply partial edits and downgrade cleanly to `HookOutcome::Fallback`.

---

## Verification Gates

Security and boundary invariants are continuously tested via:

- `just check`: formatting (`cargo fmt --check`), zero-warning `clippy --pedantic` + `unsafe_code = "forbid"`, supply-chain & license policy (`cargo deny check`), unit/integration/property tests (`cargo nextest run --workspace`), doc-tests, and `tests/architecture_dag.rs`.
- Fuzz targets under `fuzz/` (`fuzz_canonical_path`, `fuzz_tree_decode`, `fuzz_merge_lines`, `fuzz_lockfile_analyzers`).
