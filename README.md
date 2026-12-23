# Jamie

**Jamie** is a runnable, AI model-agnostic, closed-loop **Active Defense & Hardening Swarm** for software, system architectures, infrastructure-as-code, and runtime detection/response.

## Overview

Instead of splitting offensive testing and defensive engineering into separate tools, Jamie coordinates a stigmergic swarm of specialist security agents on a shared blackboard:

- **Orchestrator (Mission Lead)** — Scope, Rules of Engagement (`roe.yaml`), budgets, finding reconciliation, and HITL approvals.
- **Security Systems Engineer** — Threat modeling (STRIDE), attack-surface & trust-boundary mapping, IaC/IAM/architecture hardening.
- **Red Team Agent** — Adversarial strategy (MITRE ATT&CK), exploit chaining, and defense evasion hypotheses.
- **Pen Test Agent** — Sandboxed technical validation and deterministic PoC verification.
- **Blue Team Agent** — Detection-as-Code (Sigma, Falco, Wazuh, SIEM queries), telemetry gap analysis, and active containment playbooks.
- **Security Engineer** — AppSec code/dependency/secrets review, triage, remediation specs, and security regression tests.
- **SWE Agent** — Idiomatic patch implementation, build/test verification in isolated git worktrees, and PR authoring.

## Documentation

- [**Architecture & Design Document**](docs/DESIGN.md) — Full system architecture, stigmergic blackboard, non-LLM verification oracles, model-agnostic routing, sandboxing & RoE guardrails, and phased roadmap.
- [**Ecosystem Analysis**](docs/ECOSYSTEM_ANALYSIS.md) — Architectural review of open-source security AI agent repositories and the design patterns adopted into Jamie.

## Status

Design finalized — Phase 1 implementation next.
