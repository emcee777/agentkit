---
name: Firewall Bypass / False Negative Report
about: Report a command or file-edit that AgentShield should block (use Private Security Advisories for sensitive zero-day bypasses)
title: "[bypass] "
labels: ["security", "agentshield"]
assignees: ""
---

> **Important:** If this bypass poses an active high-severity security risk (for example, a generic parser bypass, policy-weakening flaw, or approval bypass), please report it privately via [GitHub Private Vulnerability Reporting](https://github.com/emcee777/agentkit/security/advisories/new) instead of opening a public issue.

## Command or File Action
Provide the minimal non-secret reproducer command or tool input:

```bash
```

## `agentshield explain` Output
Paste the output of `agentshield explain "<command>"` (redact any private paths or tokens):

```text
```

## Expected Verdict
- **Expected Decision:** (`deny` / `ask` / `warn`)
- **Expected Pack:** (e.g., `core.filesystem`, `core.git`, `database`, `exfil_supply_chain`, `tool_guard`)
- **Why it is dangerous:** Briefly describe the destructive or exfiltration risk.

## Environment
- **`agentshield --version`:**
- **Policy Preset / Custom Config:** (`default` / `balanced` / `strict` / `paranoid`)
- **Agent Protocol (if hook-specific):** (Claude Code / Codex CLI / Antigravity CLI / Gemini CLI / Cursor / Copilot CLI)
