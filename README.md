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

## Key Guarantees

- **No Oracle Proof, No Verified Finding** — Predeclared non-LLM verification predicates (`oob_canary`, `canary_row`, `cross_identity_differential`), independent fail-then-pass tests, diff-scoped `ast` mutation checks, and variant + white-box bypass replay.
- **Python 3.12+ Stdlib-First (2 Core Packages)** — Only `pydantic` and `PyYAML` in the Phase 1 core runtime; native stdlib HTTP model routing (cloud + local Ollama/vLLM), SQLite WAL event-sourcing, and SHA-256 hash-chained audit ledger.
- **Untrusted Data Never Holds Privilege** — Hardened Docker sandbox broker, `--internal` zero-egress bridges, irreversible secret + canary redaction, per-role tool allowlists, advisory-only Reviewer/Manager, and fail-closed Human Decision Checkpoints (`CP-1`–`CP-6`).
- **Cross-Platform** — Linux, macOS, and Windows 10/11 (WSL2 + Docker Desktop).

## Planned CLI Surface

```bash
jamie doctor                                      # Verify Python/Git/Docker/WSL2 & probe models
jamie run --lab                                   # Run safe zero-egress closed-loop benchmark lab
jamie run --target ./repo --roe ./roe.yaml        # Run authorized Tier 0-2 assessment
jamie checkpoints list <mission_id>               # Inspect & approve/reject paused CP-1..CP-6 gates
jamie audit verify <mission_id>                   # Verify SHA-256 hash-chained ledger & RoE signature
jamie report <mission_id> --format md|sarif|json  # Export deterministic evidence-backed reports
```

## Documentation

- [**Architecture & Design Document (v1.2)**](docs/DESIGN.md) — Complete Phase 1 design baseline: Python 3.12+ stdlib-first minimal-dependency spec, core + opt-in agent roster, Mission & Finding state machines, predeclared Oracle Contracts, Tool Capability Matrix, Jamie threat model, Human Decision Checkpoints, Linux/macOS/Windows requirements & minimum-model matrix, SQLite/`roe.yaml`/`models.yaml`/`agent.yaml` contracts, optional external ARTEX adapter, lab spec, evaluation metrics, and phased roadmap.
- [**Ecosystem Analysis**](docs/ECOSYSTEM_ANALYSIS.md) — Architectural review of open-source security AI agent repositories (including Strix, Shannon, ARTEX, PentAGI, CAI, RedAmon, Pentest-Swarm-AI, SamiGPT) and the design patterns adopted into Jamie.

## Status

**Design v1.2 — Design Baseline (Ready for Phase 1)** (Python 3.12+ stdlib-first; cross-platform: Linux, macOS, Windows WSL2).
