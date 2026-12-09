---
name: Feature Request
about: Suggest a new safety rule, capability, or agent integration for AgentKit
title: "[feat] "
labels: ["enhancement"]
assignees: ""
---

## Problem Statement
Describe the workflow gap, safety risk, or multi-agent pain point you want to solve.

## Proposed Solution
Which binary (`agentkit`, `agentshield`, `agentlog`, `agentmeter`, `agentpost`, `agentgraph`, `agentmem`, `agentmux`) would this extend, and what CLI flags, MCP tools, or rules would it add?

## Compatibility & Security Considerations
- Does this maintain `#![forbid(unsafe_code)]` and zero C FFI?
- Does this affect any of the 6 supported coding agent hook wire contracts?
- Are there any false-positive or fail-open edge cases to account for?

## Alternatives Considered
Any workarounds or alternative designs you considered.
