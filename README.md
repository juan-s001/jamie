# Jamie

**Jamie** is a runnable, AI model-agnostic, closed-loop **Active Defense & Hardening Swarm** for software, system architectures, infrastructure-as-code, and runtime detection/response.

## Overview

Instead of splitting offensive testing, defensive operations, and software quality into separate tools, Jamie coordinates **1 Orchestrator + 9 specialist agents** (10 total) on an event-sourced blackboard with deterministic non-LLM verification oracles and configurable **Human Decision Checkpoints** (`CP-1`–`CP-6`):

- **Orchestrator** — Finding state machine, task leases, budgets, canonical deduplication, and Human Decision Checkpoints.
- **Security Systems Engineer** — Threat modeling (STRIDE), trust-boundary mapping, and IaC/IAM/architecture hardening.
- **Red Team** — Adversarial strategy (MITRE ATT&CK), exploit chaining, and recon tool orchestration.
- **Pen Tester** — Sandboxed hypothesis validation, predeclared oracle execution, and original/variant exploit replay.
- **Blue Team** — Detection-as-Code (Sigma/Falco), telemetry gap analysis, and containment proposals (behind CP-5).
- **Security Engineer** — SAST/SCA/secrets triage, root-cause analysis, and remediation specs.
- **SWE Agent** — Minimal patch implementation in isolated git worktrees (never edits tests).
- **Test Engineer** — Sole author of security regression, unit, negative, and fuzz tests, plus mutation/flake checks.
- **Quality Engineer** — Lint, type, complexity, coverage, compatibility, and performance gates.
- **Reviewer Engineer** *(advisory)* — Independent adversarial review for bypasses, side effects, and scope discipline.

## Documentation

- [**Architecture & Design Document (v0.5)**](docs/DESIGN.md) — Python 3.12+ stdlib-first minimal-dependency spec (2 core packages), RACI & glossary, Finding state machine, predeclared Oracle Contracts, security/threat model of Jamie itself, Human Decision Checkpoints, Linux/macOS/Windows requirements & minimum-model matrix, lab spec, evaluation metrics, and phased roadmap.
- [**Ecosystem Analysis**](docs/ECOSYSTEM_ANALYSIS.md) — Architectural review of open-source security AI agent repositories and the design patterns adopted into Jamie.

## Status

**Design v0.5 — ready for Phase 1** (Python 3.12+ stdlib-first; cross-platform: Linux, macOS, Windows WSL2; lab MVP scaffolding next).
