# Jamie

**Jamie** is a runnable, AI model-agnostic, closed-loop **Active Defense & Hardening Swarm** for software, system architectures, infrastructure-as-code, and runtime detection/response.

## Overview

Instead of splitting offensive testing, defensive operations, and software quality into separate tools, Jamie coordinates **1 deterministic Orchestrator + 10 core specialist agents** (11 total) on a SHA-256 hash-chained event-sourced blackboard with deterministic non-LLM verification oracles and fail-closed **Human Decision Checkpoints** (`CP-1`–`CP-6`):

- **Orchestrator** — Pure deterministic Finding/Mission state machine, task leases, budgets, canonical deduplication, crash-safe resume, and Human Decision Checkpoints.
- **Manager** *(advisory)* — Risk-based prioritization, checkpoint decision briefs, and executive status summaries.
- **Security Systems Engineer** — STRIDE threat modeling, Architecture Decision Records (ADRs), IaC policy checks, and `CP-1`/`CP-3` checkpoints.
- **Red Team** — Attack-Surface Graph construction, stigmergic priority/decay scheduling, campaign planning, and dual-track reconciliation.
- **Pen Tester** — Policy-enforced oracle verification and deterministic replay checks.
- **Blue Team** — Detection-as-Code verification against versioned benign + alert telemetry corpora, plus stdlib UDP DNS canary support.
- **Security Engineer** — Python `ast` route/authz inventory, static triage, and remediation specs.
- **SWE Agent** — Scoped patch implementation in isolated git worktrees (hard-denied from editing tests or build/test configs).
- **Test Engineer** — Security regression tests and diff-scoped Python `ast` mutation testing.
- **Quality Engineer** — Deterministic AST syntax, cyclomatic complexity, and bare-except quality gates.
- **Reviewer Engineer** *(advisory)* — Independent read-only review emitting `ReviewNote` events without state-transition authority.

*Optional opt-in YAML specialists (off by default to prevent sprawl)*: `supply_chain_engineer`, `forensics_analyst`, and `compliance_analyst`.

## Architecture

```mermaid
flowchart TB
    Human["Human Operators (Signed roe.yaml & CP-1..CP-6 Approvals)"]

    subgraph Control["Control Plane (Zero-LLM)"]
        Orch["Deterministic Orchestrator (State Machine, Leases, Budgets)"]
        BB["Hash-Chained Blackboard (SQLite WAL / PostgreSQL)"]
        CP["Fail-Closed Checkpoint Manager (CP-1..CP-6)"]
    end

    subgraph Swarm["Specialist Agent Swarm"]
        Disco["Discovery & Strategy: Security Engineer, Systems Engineer, Red Team"]
        Remed["Remediation & Quality: SWE Agent, Test Engineer, Quality Engineer"]
        Def["Verification & Defense: Pen Tester, Blue Team"]
        Adv["Advisory Only: Manager, Reviewer Engineer"]
    end

    subgraph Guard["Enforcement & Execution Boundary"]
        Policy["PolicyEngine (Per-Role Allowlists & Egress Guard)"]
        Oracles["Deterministic Oracles (Canary, AST Mutation, IaC, Detection, Quality)"]
        Sandbox["Hardened Docker Sandbox (--internal, --cap-drop ALL, runsc/kata)"]
        Router["Stdlib ModelRouter & Irreversible Redactor / SecretsVault"]
        Active["Tier 3 Active Defense (Corroboration, Signed Playbooks, TTL Rollback)"]
    end

    Human --> CP
    Human --> Orch
    Orch <--> BB
    CP <--> BB

    BB <--> Disco
    BB <--> Remed
    BB <--> Def
    BB -. read-only .-> Adv

    Disco --> Policy
    Remed --> Policy
    Def --> Policy
    Adv -. read-only .-> Policy

    Policy --> Oracles
    Policy --> Sandbox
    Policy --> Router
    Policy --> Active
    Oracles --> BB
    Active --> CP
```

## Key Guarantees

- **No Oracle Proof, No Verified Finding** — Predeclared non-LLM verification predicates (`oob_canary`, `canary_row`, `cross_identity_differential`), diff-scoped stdlib `ast` mutation checks, IaC/Detection/Quality oracles, and deterministic variant replay.
- **Python 3.12+ Stdlib-First (2 Core Packages)** — Strictly `pydantic` and `PyYAML` in runtime dependencies; stdlib HTTP model routing (cloud + local Ollama/vLLM with zero auto-redirects), SQLite WAL + PEP 249 PostgreSQL event-sourcing, and SHA-256 hash-chained audit ledger.
- **Untrusted Data Never Holds Privilege** — Hardened Docker sandbox broker (`--internal` zero-egress bridges, `--cap-drop ALL`, `--read-only`, non-root, optional `runsc`/`kata-runtime`), resolved-IP/punycode/6to4 egress guard, irreversible secret + canary redaction, per-role tool allowlists, advisory-only Reviewer/Manager, and fail-closed Human Decision Checkpoints (`CP-1`–`CP-6`).
- **Tier 3 Active Defense Guardrails** — Requires ≥2 independent telemetry corroboration sources, HMAC-signed playbooks, dry-run simulation, mandatory `CP-5` approval (with multi-channel HMAC verification + nonce replay protection), and TTL auto-rollback.
- **Cross-Platform** — Linux, macOS, and Windows 10/11 (WSL2 + Docker Desktop).

## Quickstart

Requires **Python 3.12+** (and Docker for isolated container sandboxes).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Verify environment & models configuration
jamie doctor --models ./configs/models.example.yaml

# Run full test suite
pytest -v
```

## CLI Usage

```bash
jamie doctor [--models ./configs/models.example.yaml]
jamie run --roe ./configs/roe.lab.yaml --db ./jamie.db [--dry-run]
jamie status --db ./jamie.db --mission jamie-local-lab
jamie checkpoints list --db ./jamie.db --mission jamie-local-lab [--pending]
jamie checkpoints resolve --db ./jamie.db --mission jamie-local-lab --id <cp_id> --action APPROVE --actor human:you
jamie audit verify --db ./jamie.db
jamie report --db ./jamie.db --mission jamie-local-lab --format markdown|json|sarif [--output report.sarif]
```

## Documentation

- [**Architecture & Design Document (v1.2)**](docs/DESIGN.md) — Complete system design, contracts, state machines, threat model, checkpoints, and phased roadmap.
- [**Ecosystem Analysis**](docs/ECOSYSTEM_ANALYSIS.md) — Architectural review of open-source security AI agent repositories and the design patterns adopted into Jamie.
- [**Security Policy**](SECURITY.md) — Authorized-use requirements and private vulnerability reporting.

## License

Licensed under the [Apache License 2.0](LICENSE).
