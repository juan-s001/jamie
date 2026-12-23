# Jamie

**Jamie** is a runnable, AI model-agnostic, closed-loop **Active Defense & Hardening Swarm** for software, system architectures, infrastructure-as-code, and runtime detection/response.

## Overview

Instead of splitting offensive testing, defensive operations, and software quality into separate tools, Jamie coordinates a stigmergic swarm of **10 specialist agents** on a shared blackboard with configurable **Human Decision Checkpoints** (`CP-1`–`CP-6`):

- **Orchestrator (Mission Lead)** — Scope, Rules of Engagement (`roe.yaml`), budgets, finding reconciliation, and Human Checkpoint coordination.
- **Security Systems Engineer** — Threat modeling (STRIDE), attack-surface & trust-boundary mapping, IaC/IAM/architecture hardening.
- **Red Team Agent** — Adversarial strategy (MITRE ATT&CK), exploit chaining, and defense evasion hypotheses.
- **Pen Test Agent** — Sandboxed technical validation, deterministic PoC verification, and post-patch exploit replay.
- **Blue Team Agent** — Detection-as-Code (Sigma, Falco, Wazuh, SIEM queries), telemetry gap analysis, and active containment playbooks.
- **Security Engineer** — AppSec code/dependency/secrets review, triage, and root-cause remediation specs.
- **SWE Agent** — Idiomatic patch implementation and refactoring in isolated git worktrees.
- **Test Engineer** — Deterministic security regression, unit, integration, fuzz, and negative/edge-case tests + coverage & flake checks.
- **Quality Engineer** — Maintainability, lint/type gates, complexity, performance regression checks, and release readiness.
- **Reviewer Engineer** — Independent adversarial code, IaC, and detection-rule review for bypasses, side effects, and scope discipline.

## Documentation

- [**Architecture & Design Document**](docs/DESIGN.md) — Full system architecture, 10-agent roster, stigmergic blackboard, Human Decision Checkpoints, non-LLM verification oracles, model-agnostic routing, sandboxing & RoE guardrails, and phased roadmap.
- [**Ecosystem Analysis**](docs/ECOSYSTEM_ANALYSIS.md) — Architectural review of open-source security AI agent repositories and the design patterns adopted into Jamie.

## Status

Design finalized — Phase 1 implementation next.
