# Contributing to AgentKit

Thank you for your interest in contributing to **AgentKit** (`https://github.com/emcee777/agentkit`)! AgentKit is dual-licensed under **MIT OR Apache-2.0** with zero corporate riders. Contributions are accepted under the same dual license and must adhere to our [Code of Conduct](CODE_OF_CONDUCT.md).

---

## 1. Developer Certificate of Origin (DCO)

Every commit in a pull request must include a `Signed-off-by` line certifying that you have the right to submit the code under `MIT OR Apache-2.0` ([DCO v1.1](https://developercertificate.org/)):

```bash
git commit -s -m "agentshield: catch additional curl exfiltration flag variant"
```

This adds `Signed-off-by: Your Name <your.email@example.com>` automatically.

---

## 2. Core Engineering & Security Standards

1. **Zero `unsafe` code (`#![forbid(unsafe_code)]`):** Every crate root (`crates/*/src/lib.rs` and `crates/*/src/main.rs`) must begin with `#![forbid(unsafe_code)]`. CI enforces this mechanically across all 9 crates.
2. **Zero C FFI & minimal dependencies:** Keep dependencies strictly pure Rust and share common primitives in `crates/agentkit-core`. Never introduce backtracking regex crates (e.g., `fancy-regex`), vendored C parsers, or unnecessary async runtimes (`tokio`).
3. **Bounded linear-time execution & fail-closed security:** All parsers, transcript indexers, config loaders, and MCP servers must enforce explicit byte, depth, and count caps and reject symlinks/FIFOs via `symlink_metadata()`.
4. **Monotonic trust boundaries & no approval footguns:** Auto-discovered repository `.agentshield.toml` files must remain strictly strengthen-only. Never add a `--yes` or non-interactive bypass flag to `agentshield approve`.
5. **Safe subprocess & filesystem hygiene:** Never pass untrusted arguments through `sh -c` (use `Command::new(...)` argument arrays and `--` separators), never slice `&str` at arbitrary byte offsets (use UTF-8-safe char boundaries), and create sensitive files via `agentkit_core::fs::write_atomic_mode(..., Some(0o600))`.
6. **6-agent wire protocol parity:** Changes to hook-facing tools (`agentshield`, `agentmeter`) must preserve exact wire contracts for Claude Code, Codex CLI (strict 3-field JSON), Antigravity CLI (strict 2-field camelCase protojson), Gemini CLI, Cursor, and GitHub Copilot CLI (see [docs/HOOK-PROTOCOLS.md](docs/HOOK-PROTOCOLS.md)).
7. **Regression tests for every rule or bypass fix:** Firewall rule additions or bypass fixes must add both an adversarial detection case and a false-positive guard case to `crates/agentshield/src/corpus.rs` and `crates/agentshield/tests/`.

---

## 3. Pre-PR Verification Checklist

Run the full verification suite locally before opening a pull request:

```bash
# 1. Verify formatting
cargo fmt --all -- --check

# 2. Verify zero clippy warnings across all crates and test targets
cargo clippy --workspace --all-targets -- -D warnings

# 3. Run all workspace unit & integration tests
cargo test --workspace --locked

# 4. Run the 160+ case AgentShield security benchmark corpus (100% catch, 0% FP)
cargo run --release --locked -p agentshield -- bench --corpus

# 5. Verify live health probes and bash 3.2 installer syntax
cargo run --release --locked -p agentshield -- doctor
cargo run --release --locked -p agentkit -- doctor
bash -n scripts/install-local.sh
```

---

## 4. Reporting Security Bypasses or Vulnerabilities

If you find a security bypass or credential-handling bug, please do **not** open a public PR or public issue with a live exploit before coordinating disclosure. Follow [SECURITY.md](SECURITY.md) to report privately via GitHub Security Advisories.
