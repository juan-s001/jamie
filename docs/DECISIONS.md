# Architectural Decisions

## ADR-001: Three-Layer Security Stack (PurpleGuard -> Jamie -> Doorkeeper)

Jamie is designed as the **mission-orchestrator layer** in a three-layer security stack alongside two sibling projects:

1. **[PurpleGuard](https://github.com/juan-s001/purpleguard-code-review)** — *Find issues in code*: deterministic SAST, secrets, IaC, and SCA scanning for repositories and PRs.
2. **[Jamie](https://github.com/juan-s001/jamie)** — *Verify, remediate, and prove fixes*: deterministic finding state machine, non-LLM verification & replay oracles, isolated worktree patch guards, Blue Team detection validation, and HMAC-signed human checkpoints (`CP-1`–`CP-6`).
3. **[Doorkeeper](https://github.com/juan-s001/doorkeeper)** — *Enforce policy at runtime*: runtime gateway and access/egress control boundary for live services and agent traffic.

### Why Jamie Keeps a Standalone 2-Dependency Stdlib Core

Rather than requiring PurpleGuard and Doorkeeper as mandatory Python package imports, Jamie deliberately ships lightweight, pure-stdlib built-in checks (Python `ast` SAST/routes, egress guard, secret redactor) under a strict **2-package runtime dependency cap (`pydantic` + `PyYAML`)**:

- **Zero-config onboarding**: `pip install -e . && jamie demo` works out of the box with no external binaries, no sibling repo clones, and no Docker required for the deterministic path.
- **Process/network isolation**: External scanners (including PurpleGuard, Semgrep, Trivy, Checkov) and runtime gateways (Doorkeeper) are designed to integrate across clean process/CLI/HTTP/MCP boundaries rather than shared in-process Python imports.
- **Defense-in-depth**: Even when deployed behind Doorkeeper or fed findings from PurpleGuard, Jamie's own `PolicyEngine`, `EgressGuard`, and `Redactor` remain active as a fail-closed inner guardrail.
