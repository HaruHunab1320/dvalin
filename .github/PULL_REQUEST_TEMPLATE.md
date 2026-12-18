## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue / ADR

- Issue: <!-- #123 or N/A -->
- ADR (required for `dvalin-core` / `dvalin-proto` / boundary changes): <!-- docs/adr/000X-... or N/A -->

## Checklist

- [ ] Followed the engineering contract in [AGENTS.md](AGENTS.md) (`unsafe_code = "forbid"`, `thiserror` in libs, pure `dvalin-core`)
- [ ] Added or updated unit, integration, or property tests (`proptest`) covering behavior changes
- [ ] Updated relevant documentation ([docs/](docs/ARCHITECTURE.md), [SECURITY.md](SECURITY.md), or CLI help)
- [ ] Verified `just check` passes locally with zero warnings (`fmt-check`, `clippy`, `deny`, `nextest`, `doctest`, `boundary`)
- [ ] Contributions are dual-licensed under `MIT OR Apache-2.0`
