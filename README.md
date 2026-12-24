# Jamie

**Jamie** is a runnable, AI model-agnostic, closed-loop **Active Defense & Hardening Swarm** for software, system architectures, infrastructure-as-code, and runtime detection/response.

## Overview

Instead of splitting offensive testing, defensive operations, and software quality into separate tools, Jamie coordinates **1 deterministic Orchestrator + 10 core specialist agents** (11 total) on an event-sourced blackboard with deterministic non-LLM verification oracles and configurable **Human Decision Checkpoints** (`CP-1`–`CP-6`):

- **Orchestrator** — Pure deterministic Finding state machine, task leases, budgets, canonical deduplication, and Human Decision Checkpoints.
- **Manager** *(advisory)* — Risk-based prioritization, checkpoint decision briefs & digests (`CP-1`–`CP-6`), trade-off framing, and executive summaries.
- **Security Systems Engineer** — Threat modeling (STRIDE), trust-boundary mapping, and IaC/IAM/architecture hardening.
- **Red Team** — Adversarial strategy (MITRE ATT&CK), exploit chaining, and recon tool orchestration.
- **Pen Tester** — Sandboxed hypothesis validation, predeclared oracle execution, and original/variant exploit replay.
- **Blue Team** — Detection-as-Code (Sigma/Falco), telemetry gap analysis, and containment proposals (behind CP-5).
- **Security Engineer** — SAST/SCA/secrets triage, Python `ast` route/authz inventory, root-cause analysis, and remediation specs.
- **SWE Agent** — Minimal patch implementation in isolated git worktrees (hard-denied from editing tests or test/build configs).
- **Test Engineer** — Sole author of security regression, unit, negative, and fuzz tests, plus diff-scoped mutation/flake checks.
- **Quality Engineer** — Lint, type, complexity, coverage, compatibility, and performance gates.
- **Reviewer Engineer** *(advisory)* — Independent adversarial review for bypasses, side effects, and scope discipline (invoked post-replay, max 1 rework loop).

*Optional opt-in YAML specialists (off by default to prevent sprawl)*: `supply_chain_engineer`, `forensics_analyst`, and `compliance_analyst`.

## Documentation

- [**Architecture & Design Document (v1.1)**](docs/DESIGN.md) — Complete Phase 1 design baseline: Python 3.12+ stdlib-first minimal-dependency spec (2 core packages), core + opt-in agent roster, Finding state machine, predeclared Oracle Contracts, Jamie threat model, Human Decision Checkpoints, Linux/macOS/Windows requirements & minimum-model matrix, SQLite/`roe.yaml`/`models.yaml` contracts, optional external ARTEX adapter, lab spec, evaluation metrics, and phased roadmap.
- [**Ecosystem Analysis**](docs/ECOSYSTEM_ANALYSIS.md) — Architectural review of open-source security AI agent repositories (including ARTEX, Strix, Shannon, PentAGI, CAI, RedAmon, Pentest-Swarm-AI) and the design patterns adopted into Jamie.

## Status

**Design v1.1 — Design Baseline (Ready for Phase 1)** (Python 3.12+ stdlib-first; cross-platform: Linux, macOS, Windows WSL2).
