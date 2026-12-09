# AgentKit Project Governance

AgentKit is an open-source, pure-Rust tooling suite dual-licensed under **MIT OR Apache-2.0** (`https://github.com/emcee777/agentkit`). This document describes how decisions are made, how contributors advance to maintainership, and how security and licensing guarantees are protected over time.

---

## 1. Governance Model

AgentKit operates under a **BDFL (Project Lead) + Core Contributors** model designed to keep engineering quality high, reviews fast, and architectural invariants non-negotiable.

### Roles

1. **Users & Reporters:** Anyone opening bug reports, bypass reports, false-positive reports, or feature requests.
2. **Contributors:** Anyone submitting pull requests signed under the Developer Certificate of Origin (DCO).
3. **Core Contributors / Maintainers:** Trusted contributors with triage and review authority across one or more workspace crates (`agentkit-core`, `agentshield`, `agentlog`, `agentmeter`, `agentpost`, `agentgraph`, `agentmem`, `agentmux`, `agentkit`). Core Contributors review PRs, curate the security corpus, and participate in release sign-off.
4. **Project Lead (BDFL):** Repository owner (`@emcee777`), responsible for final architectural direction, tie-breaking on contentious RFCs, adding/removing Core Contributors, and safeguarding the project's licensing and security invariants.

---

## 2. Non-Negotiable Project Invariants

No pull request or RFC may weaken the following invariants without a major-version architectural review and explicit public notice:

1. **Pure OSI Licensing (`MIT OR Apache-2.0`):** AgentKit will never add corporate riders, source-available clauses, or organization-specific exclusions.
2. **Memory Safety (`#![forbid(unsafe_code)]`):** Every crate in the workspace must forbid `unsafe` code and link zero C FFI libraries.
3. **Bounded Linear-Time Security:** `agentshield` parsing and evaluation must remain strictly bounded and linear-time ($O(n)$), failing closed on indeterminate parses or policy errors.
4. **Monotonic Project Policies & Human-Only Approvals:** Auto-discovered `.agentshield.toml` configs must remain strengthen-only, and `agentshield approve` must never expose a non-interactive `--yes` bypass.
5. **Cross-Agent Wire Compatibility:** Native protocol contracts for Claude Code, Codex CLI, Antigravity CLI, Gemini CLI, Cursor, and GitHub Copilot CLI must stay regression-tested in CI.

---

## 3. Decision-Making & Pull Request Process

- **Standard Changes (bug fixes, new rules, docs, tests):** Reviewed by at least one Maintainer / Core Contributor and merged once all CI gates pass (`fmt`, `clippy -D warnings`, `test --workspace`, `agentshield bench --corpus`, binary-size check, and `#![forbid(unsafe_code)]` audit).
- **Security & Parser Changes:** Require explicit regression tests (adversarial attack vector and/or false-positive guard) in `crates/agentshield/tests/` and `corpus.rs`.
- **Breaking CLI / Wire / Policy Changes:** Discussed in a GitHub Issue marked `[RFC]` with a minimum 7-day public comment period before merge, following Semantic Versioning (`MAJOR.MINOR.PATCH`).

---

## 4. Developer Certificate of Origin (DCO)

All commits merged into `main` must include a `Signed-off-by` trailer (`git commit -s`) certifying compliance with the [Developer Certificate of Origin v1.1](https://developercertificate.org/):

```text
Signed-off-by: Your Name <your.email@example.com>
```

By signing off, you affirm that you have the right to submit the contribution under AgentKit's dual `MIT OR Apache-2.0` license. No separate CLA is required.

---

## 5. Becoming a Core Contributor

Contributors who consistently submit high-quality, well-tested pull requests, help triage bypass or false-positive issues, and uphold the [Code of Conduct](CODE_OF_CONDUCT.md) may be nominated by any existing Core Contributor and appointed by the Project Lead. Maintainers who are inactive for more than 12 months may transition to Emeritus status and return on request.

---

## 6. Security Advisories & Releases

- Vulnerability and firewall-bypass reports are handled privately under [SECURITY.md](SECURITY.md) via GitHub Security Advisories (`https://github.com/emcee777/agentkit/security/advisories/new`).
- Releases are tagged (`vX.Y.Z`) from `main` only after the full cross-platform CI matrix passes, generating reproducible release archives and SHA-256 checksums for macOS (`aarch64`, `x86_64`) and Linux (`x86_64`, `aarch64`).
