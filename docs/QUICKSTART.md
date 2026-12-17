# Dvalin Quickstart (< 5 Minutes, $0 Cloud Cost)

Get a complete local Dvalin cluster running on macOS or Linux in under five minutes with zero external cloud dependencies:

1. **`dvalind`** — Authoritative HTTP/2 + `rustls` control-plane daemon (`BLAKE3` CAS + `SQLite` WAL)
2. **`dvalin`** — Human & agent-ready CLI with Copy-on-Write (CoW) workspaces and checkout-free queries
3. **`dvalin-worker`** — Warm CoW Forge CI worker pool
4. **`dvalin-sim`** — Deterministic multi-agent chaos and load simulator

> [!NOTE]
> For production Linux deployments, systemd units, backups, restores, and reachability garbage collection, see the on-premises operations runbook at [deploy/ONPREM-OPS.md](../deploy/ONPREM-OPS.md).

---

## 1. Prerequisites & Local Build

Ensure you have the Rust toolchain (automatically selected by `rust-toolchain.toml`) and build all four binaries locally:

```sh
git clone git@github.com:HaruHunab1320/dvalin.git
cd dvalin
cargo build --release --bins
export PATH="$PWD/target/release:$PATH"
```

Verify the binaries are on your `PATH`:

```sh
dvalind --version
dvalin --version
dvalin-worker --version
dvalin-sim --version
```

---

## 2. Generate Keys, TLS Certificates & Start `dvalind`

Create a local scratch directory for the server and client, mint an Ed25519 issuer keypair, and generate a self-signed `rustls` TLS certificate:

```sh
mkdir -p /tmp/dvalin-quickstart/{server,client}

dvalind keygen --out /tmp/dvalin-quickstart/server/issuer.json
dvalind tls-init \
  --hosts localhost,127.0.0.1 \
  --cert-out /tmp/dvalin-quickstart/server/dvalind.crt.pem \
  --key-out /tmp/dvalin-quickstart/server/dvalind.key.pem
```

Start `dvalind` in **Terminal 1** (listening on `127.0.0.1:8443` with TLS and strict Ed25519 capability verification):

```sh
dvalind serve \
  --listen 127.0.0.1:8443 \
  --data-dir /tmp/dvalin-quickstart/server/data \
  --tls-cert /tmp/dvalin-quickstart/server/dvalind.crt.pem \
  --tls-key /tmp/dvalin-quickstart/server/dvalind.key.pem \
  --issuer-key /tmp/dvalin-quickstart/server/issuer.json
```

> [!TIP]
> For quick loopback-only experiments without TLS, you can pass `--insecure-http` to `dvalind serve`. You can also store `listen`, `data_dir`, `tls_cert`, `tls_key`, `insecure_http`, and `issuer_keys` in a TOML file and run `dvalind serve --config server.toml`.

In **Terminal 2**, verify the unauthenticated health endpoint:

```sh
curl --cacert /tmp/dvalin-quickstart/server/dvalind.crt.pem \
  https://127.0.0.1:8443/v1/health
```

---

## 3. Mint a Scoped Ed25519 Capability Token

In **Terminal 2**, mint a least-privilege token for repository `demo` granting `read,write,land` permissions for `1` hour (`3600` seconds):

```sh
TOKEN_JSON=$(dvalind mint-token \
  --issuer-secret /tmp/dvalin-quickstart/server/issuer.json \
  --issuer authority:local \
  --subject human:alice \
  --repo demo \
  --permissions read,write,land \
  --ttl-secs 3600)

export DVALIN_TOKEN=$(printf '%s' "$TOKEN_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["bearer"])')
```

> [!TIP]
> Local clients and autonomous agents can also generate their own Ed25519 keys with `dvalin auth keygen`, inspect their hex public key via `dvalin auth pubkey --key <path>`, and mint self-signed dev tokens via `dvalin auth token-sign`.

---

## 4. Initialize Workspace, Seed Initial Commit & Land Changes

Initialize the local `.dvalin/` directory (leaving `--server` unset first so `workspace create` initializes an empty root tree locally before `refs/heads/main` exists on the server):

```sh
cd /tmp/dvalin-quickstart/client

dvalin init \
  --repo demo \
  --actor human:alice \
  --branch refs/heads/main

dvalin workspace create ws-init --activate
```

Populate files inside `.dvalin/workspaces/ws-init/` (including a minimal `dvalin.toml` Forge manifest):

```sh
mkdir -p .dvalin/workspaces/ws-init/src

cat <<'EOF' > .dvalin/workspaces/ws-init/README.md
# Demo Repository
Managed by Dvalin.
EOF

cat <<'EOF' > .dvalin/workspaces/ws-init/src/lib.rs
pub fn greeting() -> &'static str {
    "hello from dvalin"
}
EOF

cat <<'EOF' > .dvalin/workspaces/ws-init/dvalin.toml
[forge]
default_timeout_secs = 30

[targets.check-src]
tier = "fast"
sources = ["src/**/*.rs"]
command = ["/bin/sh", "-c", "test -f src/lib.rs"]
EOF
```

Inspect `O(edited)` status and local diff, then commit to `dvalind` (`refs/heads/main`):

```sh
export DVALIN_SERVER="https://127.0.0.1:8443"
export DVALIN_CA_CERT="/tmp/dvalin-quickstart/server/dvalind.crt.pem"

dvalin status
dvalin diff
dvalin commit -m "initial demo import"
```

Now that `refs/heads/main` exists on `dvalind`, try a sparse CoW checkout in a second workspace, edit a file, commit without advancing `refs/heads/main`, and optimistically land:

```sh
dvalin --ndjson checkout --ref refs/heads/main --sparse src --workspace-id ws-agent

cat <<'EOF' > .dvalin/workspaces/ws-agent/src/lib.rs
pub fn greeting() -> &'static str {
    "hello from sparse CoW workspace"
}
EOF

CS_OUT=$(dvalin --json commit --no-update-ref -m "update greeting from sparse workspace")
CS_ID=$(printf '%s' "$CS_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["changeset"]["id"])')

dvalin --json land --changeset "$CS_ID" --target-ref refs/heads/main
```

Sync the first workspace (`ws-init`) to the new head of `refs/heads/main`, and manage workspaces:

```sh
dvalin sync --workspace-id ws-init
dvalin workspace list
dvalin workspace prune --workspace-id ws-agent
```

---

## 5. Run Checkout-Free Queries & JSON/NDJSON Modes

Query files, trees, history, blame, diffs, and affected Merkle subtrees directly against `dvalind` **without** needing a checked-out working tree:

```sh
dvalin query tree --repo demo --ref refs/heads/main --recursive
dvalin query read --repo demo --ref refs/heads/main --path src/lib.rs
dvalin query history --repo demo --ref refs/heads/main --limit 5
dvalin query blame --repo demo --ref refs/heads/main --path src/lib.rs
dvalin --json query diff --repo demo --base "$CS_ID" --target "$CS_ID"
dvalin --json query affected --repo demo --candidate "$CS_ID"
```

Every `dvalin` subcommand supports:
- Human-readable text output (default)
- `--json`: single deterministic `CliJsonEnvelope` line
- `--ndjson`: streaming `NdjsonEvent` lines (`progress`, `workspace_materialized`, `changeset_committed`, `diagnostic`, `finished`)

---

## 6. Validate and Run a Forge CoW Worker (`dvalin-worker`)

Validate initialization of the Forge warm CoW worker pool against your local CAS, Action Cache, and `dvalin.toml` manifest (`--once --json` prints a readiness report and exits):

```sh
dvalin-worker \
  --cas-dir /tmp/dvalin-quickstart/client/.dvalin/cas \
  --cache-dir /tmp/dvalin-quickstart/client/.dvalin/cache \
  --workspaces-dir /tmp/dvalin-quickstart/client/.dvalin/workspaces \
  --concurrency 4 \
  --config /tmp/dvalin-quickstart/client/.dvalin/workspaces/ws-init/dvalin.toml \
  --json \
  --once
```

To dispatch queued Forge jobs against a running `dvalind` coordinator over HTTP/2 + `rustls` (or use `--queue-dir <path>` for a local file-backed queue; omit `--once` to poll continuously until `Ctrl+C`/`SIGTERM`):

```sh
dvalind mint-token \
  --issuer-secret /tmp/dvalin-quickstart/server/issuer.json \
  --issuer authority:local \
  --subject worker:local-1 \
  --repo demo \
  --permissions read,write,worker \
  --ttl-secs 3600 > /tmp/dvalin-quickstart/worker.token
chmod 0600 /tmp/dvalin-quickstart/worker.token

dvalin-worker \
  --server https://127.0.0.1:8443 \
  --token-file /tmp/dvalin-quickstart/worker.token \
  --ca-cert /tmp/dvalin-quickstart/server/dvalind.crt.pem \
  --cas-dir /tmp/dvalin-quickstart/worker/cas \
  --cache-dir /tmp/dvalin-quickstart/worker/cache \
  --workspaces-dir /tmp/dvalin-quickstart/worker/workspaces \
  --concurrency 4 \
  --env-ceiling PATH,HOME,LANG,LC_ALL,RUSTUP_HOME,CARGO_HOME \
  --json \
  --once
```

> [!NOTE]
> `dvalin-worker` strips dangerous ambient credential variables (`AWS_*`, `GITHUB_TOKEN`, `GH_TOKEN`, `DVALIN_TOKEN`, `*SECRET*`, `*PASSWORD*`, `*PRIVATE_KEY*`, `*API_KEY*`) on startup and intersects per-target `env_allowlist` with `--env-ceiling`. On Linux hosts, pass `--require-isolation` to fail closed unless user/net/mount namespace isolation and `cgroups v2` setup succeed; production systemd deployment runs `dvalin-worker` under a dedicated unprivileged OS user (`dvalin-worker`) isolated from `dvalind` keys and `meta.db` (see [deploy/systemd/dvalin-worker.service](../deploy/systemd/dvalin-worker.service)).

Environment variable fallbacks supported by `dvalin-worker`: `DVALIN_SERVER_URL`, `DVALIN_TOKEN`, `DVALIN_WORKER_TOKEN_FILE`, `DVALIN_CA_CERT`, `DVALIN_WORKER_QUEUE_DIR`, `DVALIN_WORKER_ID`, `DVALIN_CAS_DIR`, `DVALIN_CACHE_DIR`, `DVALIN_WORKSPACES_DIR`, `DVALIN_WORKER_CONCURRENCY`, `DVALIN_WORKER_ENV_CEILING`, and `DVALIN_FORGE_CONFIG`.

---

## 7. Run a 50-Agent Local Chaos Simulation (`dvalin-sim`)

Stress-test an in-process `dvalind` server (over `rustls` TLS), `LocalWorkspaceProvider`, `CliApp`, forced 3-way conflict storms, and final `BLAKE3` Merkle root integrity locally at `$0` cost:

```sh
dvalin-sim \
  --agents 50 \
  --rounds 3 \
  --seed 42 \
  --conflict-rate 0.15 \
  --files 200 \
  --tls \
  --json
```

Useful thresholds for automated regression checks:
- `--min-cas-hit-rate 0.99` — fail if warm CAS hit ratio drops below 99%
- `--max-p95-ms 200` — fail if p95 CoW workspace setup latency exceeds 200 ms
- `--no-sparse` — benchmark full-tree CoW checkouts instead of sparse checkouts

---

## 8. Check Prometheus `/metrics`, Hot SQLite Backup/Restore & CAS GC

Scrape server metrics (`GET /metrics`, which requires an Ed25519 capability token carrying `Permission::Worker` or `Permission::Admin`) and run online operations commands locally against `/tmp/dvalin-quickstart/server/data`:

```sh
METRICS_TOKEN=$(dvalind mint-token \
  --issuer-secret /tmp/dvalin-quickstart/server/issuer.json \
  --issuer authority:local \
  --subject ops:prometheus \
  --repo demo \
  --permissions admin \
  --ttl-secs 3600 | python3 -c 'import json,sys; print(json.load(sys.stdin)["bearer"])')

curl --cacert /tmp/dvalin-quickstart/server/dvalind.crt.pem \
  -H "Authorization: Bearer $METRICS_TOKEN" \
  https://127.0.0.1:8443/metrics

dvalind backup \
  --data-dir /tmp/dvalin-quickstart/server/data \
  --out /tmp/dvalin-quickstart/server/meta.backup.db \
  --json

dvalind gc \
  --data-dir /tmp/dvalin-quickstart/server/data \
  --cache-dir /tmp/dvalin-quickstart/client/.dvalin/cache \
  --dry-run \
  --json

# Stop `dvalind serve` (Ctrl+C in Terminal 1) before replacing `meta.db` via restore:
dvalind restore \
  --backup /tmp/dvalin-quickstart/server/meta.backup.db \
  --data-dir /tmp/dvalin-quickstart/server/data \
  --json
```

---

## 9. Migrate an Existing Git Repository & Export Mirror (`import-git` / `mirror-git`)

Import an existing Git repository directly into `dvalind` (`cas/` + `meta.db`) using fast incremental delta streaming (`--delta`, enabled by default):

```sh
dvalind import-git \
  --repo migrated-app \
  --source /path/to/existing-git-repo \
  --data-dir /tmp/dvalin-quickstart/server/data \
  --delta \
  --json
```

Useful import flags:
- `--refs <REF,...>` — repeatable or comma-delimited Git refs/ranges (defaults to all refs)
- `--max-commits <N>` — bound history import depth to the latest `N` commits per ref
- `--full-tree` — force `git fast-export --full-tree` emission instead of `--delta` (`conflicts_with = --delta`)
- `--submodules <reject|skip|record-marker>` — control `160000` gitlink entries (defaults to `reject`)

Export landed Dvalin changesets incrementally back to a local Git repository (and optional bare/remote target via `--remote`) using `dvalind mirror-git`:

```sh
dvalind mirror-git \
  --repo migrated-app \
  --target /tmp/dvalin-quickstart/migrated-mirror.git \
  --data-dir /tmp/dvalin-quickstart/server/data \
  --json
```

- By default, watermarks persist atomically to `<data-dir>/mirrors/<repo>.watermark.json` (override with `--watermark <PATH>`), making repeated `mirror-git` runs idempotent.
- Both `import-git` and `mirror-git` record persistent `admin.git_import` and `admin.git_mirror` events in `audit_log` and preserve `repo_owns_objects` ownership records for CAS garbage collection.

---

## Clean Up

```sh
rm -rf /tmp/dvalin-quickstart
```

## Next Steps

- Read [ARCHITECTURE.md](ARCHITECTURE.md) to explore the 10-crate DAG, Merkle formats, CoW internals, and `/v1/...` control plane.
- Read [FORGE-MIGRATION.md](FORGE-MIGRATION.md) to author `dvalin.toml`, configure optimistic batching, and wire AI agent hooks.
- Read [BENCHMARKS.md](BENCHMARKS.md) and run `../benches/run_benchmarks.sh` to benchmark your local hardware.
