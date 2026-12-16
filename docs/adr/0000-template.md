# ADR-XXXX: <Short Descriptive Title>

- **Status:** Proposed | Accepted | Superseded by ADR-YYYY
- **Date:** YYYY-MM-DD
- **Affected Crates:** `dvalin-core`, `dvalin-proto`, ...

## Context

What architectural force, invariant, or product requirement motivates this decision?

## Decision Drivers

- Correctness, determinism, and parallel lane isolation
- Local-first operation ($0 cloud cost) and on-prem single-box efficiency
- Backward/forward compatibility guarantees

## Decision

Specify the exact types, canonical serialization layouts, trait boundaries, or protocol schemas being frozen or changed.

## Consequences

### Positive
- ...

### Negative / Trade-offs
- ...

## Verification & Compatibility

How is this decision tested (`proptest`, `cargo-fuzz`, `architecture_dag`, wire round-trip tests), and what migration/versioning rules apply?
