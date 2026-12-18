# ADR-0005: Cross-Platform CoW Workspaces, Linux Sandbox Isolation, Git 2.39 Compatibility & Single-Server V1 Scope

- **Status:** Accepted
- **Date:** 2026-12-17
- **Affected Crates:** `dvalin-workspace`, `dvalin-forge`, `dvalin-git-bridge`, `dvalin-core`

## Context

Dvalin targets zero-cost local development on macOS (APFS) and on-premises deployment on commodity Linux servers (`ext4`/`xfs`/`btrfs` + `OverlayFS` + `cgroups v2`). Live verification on macOS APFS and a Linux `6.12` container (`aarch64`, Debian 12 userland with `git 2.39.5` and `procps-ng`) exposed four concrete platform contracts that must be frozen cleanly for contributors and operators:

1. **CoW Backend vs. APFS Kernel Floor:** macOS `clonefile(2)` clones directories in-kernel in `O(entries)`, hitting an empirical `82–112 ms` floor on 10,000 files even after removing redundant user-space post-clone walks, whereas Linux `OverlayFS` achieves true `O(1)` mount projection (`~6 ms` on 10k files) once `upperdir` deletion/opacity semantics and `/proc/self/mounts` checks are handled accurately.
2. **Linux Worker Sandbox Edge Cases:** Running unprivileged or privileged `unshare` + `pivot_root` + `cgroups v2` on Linux 6.12 exposed subtle shell/environment and signal-reaping pitfalls (`PWD`/`OLDPWD` leakage across `pivot_root`, unused cgroup handle binding, and `procps-ng` `kill` misinterpreting `-<pgid>` unless `--` precedes `-<pgid>`).
3. **Git CLI Version Skew:** Linux distribution packages such as Debian 12's `git 2.39.5` reject `--signed-commits=strip` on `git fast-export`, whereas newer Git releases support and benefit from it.
4. **V1 Scale Boundaries:** Contributors need explicit clarity on why V1 intentionally operates as a single authoritative server with bidirectional Git mirroring rather than distributed consensus.

## Decision Drivers

- Keep macOS developer machines and Linux CI/production hosts on identical semantic contracts with native CoW performance
- Fail closed on sandbox isolation failures, racy stat collisions, and symlink escapes
- Support standard Linux LTS distributions cleanly without requiring custom `git` builds
- Keep storage and workspace backends swappable behind clean async traits for future horizontal scaling

## Decision

### 1. Cross-Platform CoW Backend Selection & `DVWSIDX\t2` Dirty Detection (`dvalin-workspace`)

- **Backend Precedence (`CowBackendPreference::Auto`):**
  1. `LinuxOverlayFs` (`mount(overlay)` over shared read-only `ProjectionCache` `lowerdir` + writable `upperdir` + `workdir`) when running on Linux with mount permissions and filesystem support (`< 50 ms` 10k-file target).
  2. `MacOsClonefile` on macOS APFS (`clonefile(2)`, skipping redundant post-clone walks; `< 150 ms` 10k-file budget respecting APFS's XNU kernel floor).
  3. `LinuxFiclone` on Linux `XFS`/`Btrfs` (`FICLONE` ioctl reflinks) when `OverlayFS` mount is unavailable.
  4. `FallbackCopy` for sparse checkouts and unsupported filesystems.
- **`OverlayFS` Correctness:**
  - Verify active mounts using `parse_proc_mounts_is_mounted` against `/proc/self/mounts`.
  - Scan only `upperdir` in `O(edited)` time, handling `(0, 0)` char-device whiteouts, directory-replaced-by-file deletions, and both `trusted.overlay.opaque` and `user.overlay.opaque` xattrs (mapping `Errno::NODATA | OPNOTSUPP | RANGE | PERM | ACCESS` cleanly across kernel/privilege modes).
  - Never report `materialize_sparse` requests as `LinuxOverlayFs`.
- **Stat Index Format `DVWSIDX\t2`:**
  - Record `(ino, ctime_ns, mode_exec, blob_id)` alongside `(size, mtime_ns)` in baseline index files to catch `chmod +x` changes and same-size/same-mtime edits (`racy-stat` triggers targeted `BLAKE3` re-hashing against `BlobId`).
  - Fall back automatically to a baseline scan whenever `DirtyJournal` state is absent or across client restarts.

### 2. Linux Sandbox Containment & Fail-Closed Process Reaping (`dvalin-forge`)

- **Isolation Wrapper:** On Linux, `SandboxRunner` wraps untrusted build commands using `unshare --net --mount --mount-proc --kill-child`, performs `pivot_root` into the job workspace, unmounts `/.old_root` lazily (`umount -l`), remounts `/` read-only where permitted, and executes `unset PWD OLDPWD` before `exec "$@"`.
- **`cgroups v2` & Strict Mode:** When configured, attach the child PID directly via `attach_linux_cgroup` (`memory.max`, `cpu.max`) and evacuate on teardown. When `require_isolation = true`, fail closed if namespace or cgroup attachment fails.
- **Operator Env Ceiling & Secret Stripping:** `merge_sandbox_config` intersects job allowlists strictly against `DEFAULT_OPERATOR_ENV_CEILING`, and `dvalin-worker` strips host credential variables (`AWS_*`, `GITHUB_TOKEN`, `GH_TOKEN`, `DVALIN_TOKEN`, `*SECRET*`, `*PASSWORD*`, `*PRIVATE_KEY*`, `*API_KEY*`) on startup.
- **`procps-ng`-Safe Group Termination:** Guard `pgid <= 1` and invoke `kill -s KILL -- -<pgid>` (`--` end-of-options marker) so GNU/`procps-ng` `kill` never misparses a negative PGID as `-1`.

### 3. Runtime Git Capability Probing (`dvalin-git-bridge`)

- Probe `git fast-export -h` once via `OnceLock<bool>` (`git_fast_export_supports_signed_commits()`) and only append `--signed-commits=strip` when supported by the installed `git` binary, preserving full compatibility with `git 2.39.x` (Debian 12) and newer Git versions.

### 4. Intentional Single-Server V1 Scope (`dvalin-core`, `dvalin-server`)

- Version `0.1.x` intentionally runs a single authoritative `dvalind` node per repository cluster (`LocalNvmeCas` + optional `ColdStore`, `SQLite` WAL `MetadataStore`, optional remote `dvalin-worker` nodes).
- Distributed multi-region consensus and offline P2P sync are excluded from V1, while dyn-compatible traits (`CasStore`, `ColdStore`, `MetadataStore`, `WorkspaceProvider`) and bidirectional `GitMirrorExporter` keep both scale-out evolution and exit risk low.

## Consequences

- **Positive:** Verified deterministic execution on both macOS APFS (`261` tests) and Linux `6.12` (`262` tests, `6.27 ms` 10k-file `OverlayFS`, `1.00 ms` `dvalin-sim` workspace p95, `28.5 merges/s`), plus broad compatibility with unmodified Debian/Ubuntu LTS `git` packages.
- **Trade-offs:** Sub-50 ms 10k-file full-tree checkouts require Linux `OverlayFS` (APFS users should prefer `--sparse` checkouts on very large repos). Multi-host HA replication remains post-V1 work.
