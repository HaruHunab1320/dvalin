# Dvalin Single-Box Linux On-Premises Operations Guide

This runbook covers single-node Linux deployment, storage layout, `cgroups v2` worker isolation, hot `SQLite` WAL backup/restore, online `CAS` garbage collection, and Prometheus observability for `dvalind` and `dvalin-worker`.

---

## 1. Single-Box Hardware Sizing

All state lives locally on one Linux host (`$0` cloud dependencies):

| Workload Tier | Active Agents | vCPU | RAM | NVMe Storage | Suggested `dvalin-worker --concurrency` |
| --- | --- | --- | --- | --- | --- |
| Small team | 1–8 | 8 cores | 32 GiB | 500 GB NVMe | `4` |
| Standard swarm | 8–32 | 16–32 cores | 64–128 GiB | 1–2 TB NVMe | `8–16` |
| Heavy monorepo CI | 32–64+ | 64 cores | 256 GiB | 4 TB+ NVMe RAID-0/10 | `16–32` |

Capacity rules of thumb:
- **SQLite WAL (`meta.db`)**: typically tens to hundreds of megabytes; keep on fast local NVMe for microsecond WAL commits and reader pool queries.
- **CAS (`cas/blobs`, `cas/trees`)**: deduplicated + `zstd` level-3 compressed; size for active history + Action Cache retention window.
- **Workspaces (`workspaces/`)**: ephemeral Copy-on-Write clones/overlays; ensure sufficient free space and inodes for active `dvalin-worker` concurrency.

---

## 2. NVMe, CoW Filesystems & Mount Options

Place `/var/lib/dvalin` and `/var/lib/dvalin-worker` on local NVMe filesystems supporting Copy-on-Write (`FICLONE` or `OverlayFS`):

### Recommended: XFS with `reflink=1` (Linux `FICLONE`)

```bash
mkfs.xfs -m reflink=1,crc=1 /dev/nvme0n1p1
```

`/etc/fstab` mount options:

```text
/dev/nvme0n1p1  /var/lib/dvalin  xfs  defaults,noatime,nodiratime,discard=async  0  2
```

### Alternative: Btrfs or ext4 + OverlayFS

- **Btrfs**: supports `FICLONE` natively; mount with `noatime,ssd,discard=async`.
- **OverlayFS** (when using `OverlayFS` workspaces over ext4/XFS): requires Linux kernel `>= 5.11` for unprivileged/user-namespace or standard rootless mount compatibility; keep `workspaces/` and `cache/` on the same underlying filesystem to avoid cross-device copy fallbacks.

### Kernel Sysctl Tuning

```ini
# /etc/sysctl.d/99-dvalin.conf
fs.file-max = 2097152
fs.inotify.max_user_watches = 524288
net.core.somaxconn = 4096
vm.dirty_background_ratio = 5
vm.dirty_ratio = 15
```

Apply with `sudo sysctl --system`.

---

## 3. Privilege Separation, Worker Sandboxing & `cgroups v2` Delegation

`dvalind` and `dvalin-worker` run under separate unprivileged OS users so untrusted build/test workloads executed inside `dvalin-worker` cannot read or mutate `dvalind`'s SQLite database (`meta.db`), issuer signing keys (`/etc/dvalin/keys`), or TLS private key (`/etc/dvalin/tls/dvalind.key.pem`):

- **`dvalind.service`**: runs as `dvalin:dvalin` with `ReadWritePaths=/var/lib/dvalin` and exclusive access to `/etc/dvalin/keys` + `/etc/dvalin/tls`.
- **`dvalin-worker.service`**: runs as `dvalin-worker:dvalin-worker` with `WorkingDirectory=/var/lib/dvalin-worker`, `StateDirectory=dvalin-worker`, `ReadWritePaths=/var/lib/dvalin-worker`, and `InaccessiblePaths=/var/lib/dvalin /etc/dvalin/keys /etc/dvalin/tls`.
- Worker authentication uses a dedicated least-privilege token (`/etc/dvalin-worker/worker.token`, `0600`) minted with `read,write,worker` permissions (never `admin` or `land`), verifying `dvalind` against the public certificate at `/etc/dvalin/dvalind.crt.pem` (`0644`).
- `dvalin-worker` enables `--require-isolation` (failing closed if Linux user/net/mount namespace isolation or `cgroups v2` setup fails), strips ambient host credentials at startup, and enforces an explicit `--env-ceiling PATH,HOME,LANG,LC_ALL,RUSTUP_HOME,CARGO_HOME`.

`dvalin-worker.service` sets `Delegate=yes`, `CPUQuota=800%`, `MemoryMax=32G`, and `TasksMax=4096` so worker sandboxes run under a dedicated `cgroups v2` subtree.

Verify unified `cgroups v2` is active on the host:

```bash
stat -fc %T /sys/fs/cgroup/
# Expected output: cgroup2fs

cat /sys/fs/cgroup/cgroup.controllers
# Expected to include: cpu io memory pids
```

If `dvalin-worker` needs tighter per-host resource caps, create a systemd drop-in override:

```bash
sudo systemctl edit dvalin-worker.service
```

```ini
[Service]
CPUQuota=1200%
MemoryMax=64G
TasksMax=8192
```

---

## 4. Host Bootstrap & Systemd Installation

1. Install compiled `dvalind` and `dvalin-worker` binaries into `/usr/local/bin/` (`0755`).
2. Run the bootstrap script as `root`:

```bash
sudo ./deploy/scripts/bootstrap-host.sh \
  --hosts "localhost,127.0.0.1,dvalin.internal" \
  --repo "dvalin"
```

This creates:
- System user/group `dvalin:dvalin` (control plane) and `dvalin-worker:dvalin-worker` (worker daemon)
- `/var/lib/dvalin/{cas,cache,workspaces,backups}` (`0700`, owned by `dvalin:dvalin`)
- `/var/lib/dvalin-worker/{cas,cache,workspaces}` (`0700`, owned by `dvalin-worker:dvalin-worker`)
- `/etc/dvalin/keys/issuer.keypair.json` (`0600`), `/etc/dvalin/keys/issuer.pub.hex` (`0600`), and `/etc/dvalin/keys/bootstrap-token.json` (`0600`)
- `/etc/dvalin/tls/dvalind.key.pem` (`0600`), `/etc/dvalin/dvalind.crt.pem` (`0644` public CA cert), and `/etc/dvalin/dvalind.toml` (`0600`)
- `/etc/dvalin-worker/worker.token` (`0600`, owned by `dvalin-worker:dvalin-worker`, scoped `read,write,worker`)

3. Install and start the hardened systemd units:

```bash
sudo install -m 0644 deploy/systemd/dvalind.service /etc/systemd/system/dvalind.service
sudo install -m 0644 deploy/systemd/dvalin-worker.service /etc/systemd/system/dvalin-worker.service
sudo systemctl daemon-reload
sudo systemctl enable --now dvalind.service dvalin-worker.service
```

4. Verify health and metrics locally:

```bash
curl --cacert /etc/dvalin/dvalind.crt.pem https://127.0.0.1:8443/v1/health

METRICS_TOKEN=$(jq -r .bearer /etc/dvalin-worker/worker.token)
curl --cacert /etc/dvalin/dvalind.crt.pem \
  -H "Authorization: Bearer ${METRICS_TOKEN}" \
  https://127.0.0.1:8443/metrics
```

> **Security note:** `/v1/health` is unauthenticated for local health probes, while `/metrics` requires an Ed25519 capability token carrying `Permission::Worker` or `Permission::Admin` (such as `/etc/dvalin-worker/worker.token` or a dedicated Prometheus scraper token). Continue restricting port `8443` to trusted loopback/internal scraper subnets via host firewall (`nftables`/`ufw`) or a local reverse proxy.

---

## 5. Hot SQLite WAL Backup & Restore Runbook

`dvalind backup` uses SQLite's online backup API (`sqlite3_backup_*`) to take a transactionally consistent snapshot of the live WAL database without stopping `dvalind`, runs `PRAGMA integrity_check`, calls `fsync`, and atomically renames the snapshot into place.

### Taking a Hot Backup

```bash
sudo -u dvalin /usr/local/bin/dvalind backup \
  --data-dir /var/lib/dvalin \
  --out "/var/lib/dvalin/backups/meta-$(date -u +%Y%m%dT%H%M%SZ).db" \
  --json
```

### Restoring from Backup

Stop `dvalind` before replacing the live `meta.db` so no active writer holds stale WAL file descriptors:

```bash
sudo systemctl stop dvalind.service
sudo -u dvalin /usr/local/bin/dvalind restore \
  --backup /var/lib/dvalin/backups/meta-20261216T000000Z.db \
  --data-dir /var/lib/dvalin \
  --json
sudo systemctl start dvalind.service
```

`dvalind restore` verifies `PRAGMA integrity_check == "ok"` on the backup before modifying anything, removes stale `-wal`/`-shm` sidecars, atomically swaps the staged file into `/var/lib/dvalin/meta.db`, and confirms the database reopens cleanly in WAL mode.

---

## 6. Online CAS Garbage Collection Runbook

`dvalind gc` performs online mark-and-sweep across `/var/lib/dvalin/cas`:
- **Mark roots**:
  - All active refs and full changeset parent DAGs across all repositories in `meta.db`.
  - All active workspace lease base changesets.
  - The most recent `--wal-window` changesets in the SQLite WAL (default: `64`).
  - All Forge Action Cache entries under `--cache-dir` (`<cache_dir>/actions/**/**/*.json`), pinning `stdout_blob`, `stderr_blob`, `artifact_tree`, and `outputs[*].blob`.
- **Sweep safety**:
  - Ignores `cas/tmp` completely and skips malformed filenames.
  - Skips any unreachable file whose `mtime` is newer than `--min-age-secs` (default: `3600` seconds = 1 hour) so concurrent writers are never deleted.

### Dry Run (Recommended Before First Live Sweep)

```bash
sudo -u dvalin /usr/local/bin/dvalind gc \
  --data-dir /var/lib/dvalin \
  --cache-dir /var/lib/dvalin/cache \
  --min-age-secs 3600 \
  --wal-window 64 \
  --dry-run \
  --json
```

### Live Online Sweep

```bash
sudo -u dvalin /usr/local/bin/dvalind gc \
  --data-dir /var/lib/dvalin \
  --cache-dir /var/lib/dvalin/cache \
  --min-age-secs 3600 \
  --wal-window 64 \
  --json
```

---

## 7. Prometheus `/metrics` Scrape Config & Alerts

`dvalind` exposes Prometheus text exposition (`text/plain; version=0.0.4; charset=utf-8`) on `GET /metrics`.

### Exported Metrics

| Metric | Type | Description |
| --- | --- | --- |
| `dvalin_cas_hits_total` | `counter` | Total CAS object lookups/reads served as hits |
| `dvalin_cas_misses_total` | `counter` | Total CAS object lookups/reads resulting in misses |
| `dvalin_cas_hit_ratio` | `gauge` | Ratio `hits / (hits + misses)` (`0.000000`..`1.000000`) |
| `dvalin_http_requests_total` | `counter` | Total HTTP requests served by `dvalind` |
| `dvalin_vcs_commits_total` | `counter` | Total successful VCS commits |
| `dvalin_vcs_lands_total` | `counter` | Total successful VCS lands |
| `dvalin_vcs_conflicts_total` | `counter` | Total VCS conflicts across commit/merge/rebase/land |
| `dvalin_workspace_setup_p95_ms` | `gauge` | `p95` CoW workspace materialization latency (ms) |
| `dvalin_ci_prune_ratio` | `gauge` | Fraction of CI targets pruned by Merkle affected analysis |
| `dvalin_forge_queue_depth` | `gauge` | Current forge worker execution queue depth |

### Example `prometheus.yml` Scrape Configuration

```yaml
scrape_configs:
  - job_name: "dvalind"
    scheme: https
    scrape_interval: 15s
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/dvalin-metrics.token
    tls_config:
      ca_file: /etc/dvalin/dvalind.crt.pem
      server_name: localhost
    static_configs:
      - targets: ["127.0.0.1:8443"]
```

### Recommended Alert Thresholds

```yaml
groups:
  - name: dvalin-onprem
    rules:
      - alert: DvalinDown
        expr: up{job="dvalind"} == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "dvalind metrics target unreachable"

      - alert: DvalinCasHitRatioLow
        expr: dvalin_cas_hit_ratio < 0.70 and increase(dvalin_cas_misses_total[15m]) > 50
        for: 15m
        labels:
          severity: warning
        annotations:
          summary: "Dvalin CAS hit ratio dropped below 70%"

      - alert: DvalinVcsConflictSpike
        expr: rate(dvalin_vcs_conflicts_total[5m]) > 0.5
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "Elevated VCS merge/CAS conflict rate on dvalind"

      - alert: DvalinWorkspaceSetupSlow
        expr: dvalin_workspace_setup_p95_ms > 250
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "p95 CoW workspace setup latency exceeded 250ms (check CoW filesystem)"

      - alert: DvalinForgeQueueBackedUp
        expr: dvalin_forge_queue_depth > 64
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "Forge worker queue depth > 64 for 10m"
```
