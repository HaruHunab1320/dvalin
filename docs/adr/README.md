# Architectural Decision Records (ADRs)

Dvalin records foundational architecture, data-model, wire-protocol, storage, and security decisions as immutable, numbered ADRs in this directory.

## Index

| ADR | Title | Status | Date | Affected Crates |
| --- | --- | --- | --- | --- |
| [0000](0000-template.md) | ADR Template | Template | — | — |
| [0001](0001-core-model-and-wire-protocol.md) | Core Domain Model, Storage/Workspace Traits, and v1 Wire Protocol | Accepted | 2026-12-16 | `dvalin-core`, `dvalin-proto` |
| [0002](0002-m6-security-isolation-and-hardening.md) | M6 Pilot Hardening — Security, Isolation, Storage Ownership & Forge Coordinator Wire Contracts | Accepted | 2026-12-17 | All workspace crates |
| [0003](0003-lockfile-pruning-and-env-layers.md) | Ecosystem-Agnostic Lockfile Pruning, Shared `EnvLayerCache`, and `dvalind` Git Bridge CLI | Accepted | 2026-12-17 | `dvalin-forge`, `dvalin-workspace`, `dvalin-git-bridge`, `dvalin-server`, `dvalin-sim` |
| [0004](0004-cas-batch-writes-and-lockfile-override-scoping.md) | Crash-Safe Batched CAS Writes and `pnpm` Override Scoping | Accepted | 2026-12-17 | `dvalin-core`, `dvalin-cas`, `dvalin-forge`, `dvalin-git-bridge`, `dvalin-server` |
| [0005](0005-linux-sandbox-overlayfs-and-cross-platform-cow.md) | Cross-Platform CoW Workspaces, Linux Sandbox Isolation, Git 2.39 Compatibility & Single-Server V1 Scope | Accepted | 2026-12-17 | `dvalin-workspace`, `dvalin-forge`, `dvalin-git-bridge`, `dvalin-core` |

## When an ADR Is Required

Per [AGENTS.md](../../AGENTS.md) and [CONTRIBUTING.md](../../CONTRIBUTING.md), open and get consensus on a new ADR copied from [0000-template.md](0000-template.md) before modifying:

- Canonical `BLAKE3` encodings, `CanonicalPath` rules, or trait boundaries in `dvalin-core`
- Versioned wire endpoints, token formats, or CLI JSON/NDJSON schemas in `dvalin-proto`
- Storage durability guarantees, sandbox boundaries, or cross-platform CoW contracts
