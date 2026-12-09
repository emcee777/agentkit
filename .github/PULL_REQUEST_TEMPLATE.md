## Summary

Briefly describe what this pull request changes and why.

Closes #(issue)

## Affected Crates
- [ ] `agentkit-core`
- [ ] `agentshield`
- [ ] `agentlog`
- [ ] `agentmeter`
- [ ] `agentpost`
- [ ] `agentgraph`
- [ ] `agentmem`
- [ ] `agentmux`
- [ ] `agentkit`
- [ ] Docs / CI / Packaging

## Security & Engineering Checklist

- [ ] Commits include DCO sign-off (`git commit -s`) under `MIT OR Apache-2.0`.
- [ ] Every touched crate preserves `#![forbid(unsafe_code)]` and introduces zero C FFI dependencies.
- [ ] No weakening of monotonic `.agentshield.toml` boundaries or human-only TTY approval invariants.
- [ ] `cargo fmt --all -- --check` passes cleanly.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings.
- [ ] `cargo test --workspace --locked` passes with regression tests for all new behavior/fixes.
- [ ] If touching `agentshield`: `cargo run --release -p agentshield -- bench --corpus` reports `100.0%` catch rate and `0.0%` false-positive rate.
- [ ] Documentation and wire-protocol specs updated where applicable.
