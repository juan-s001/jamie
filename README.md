# Jamie

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB.svg)](pyproject.toml)
[![Core Deps: 2](https://img.shields.io/badge/core_deps-2_(pydantic%20%2B%20PyYAML)-2ea44f.svg)](pyproject.toml)
[![CI](https://github.com/juan-s001/jamie/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)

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
    Human(["Human Operators\nSigned roe.yaml · CP-1..CP-6"])

    subgraph Control["Control Plane (Zero-LLM)"]
        direction LR
        Orch["Deterministic Orchestrator\nState Machine · Leases · Budgets"]
        BB[("Hash-Chained Blackboard\nSQLite WAL / PostgreSQL")]
        CP{"Checkpoint Manager\nFail-Closed CP-1..CP-6"}
    end

    subgraph Swarm["Specialist Agent Swarm"]
        direction LR
        Disco["Discovery & Strategy\nSecurity · Systems · Red Team"]
        Verify["Verification & Defense\nPen Tester · Blue Team"]
        Remed["Remediation & Quality\nSWE · Test · Quality"]
        Adv["Advisory (Read-Only)\nManager · Reviewer"]
    end

    subgraph Guard["Enforcement & Execution Boundary"]
        direction TB
        Policy["PolicyEngine & Egress Guard\nPer-Role Allowlists · IP/Punycode/6to4"]
        subgraph Exec["Sandboxed Execution & Oracles"]
            direction LR
            Oracles["Deterministic Oracles\nCanary · AST Mutation · IaC · Detection"]
            Sandbox["Hardened Docker Sandbox\n--internal · cap-drop ALL · runsc/kata"]
            Router["Stdlib ModelRouter\nRedactor · SecretsVault"]
            Active["Tier 3 Active Defense\nSigned Playbooks · TTL Rollback"]
        end
    end

    Human ==>|authorize| Orch
    Human ==>|approve / abort| CP
    Orch <--> BB
    CP <--> BB

    BB <--> Disco
    BB <--> Verify
    BB <--> Remed
    BB -.->|read-only| Adv

    Disco --> Policy
    Verify --> Policy
    Remed --> Policy
    Adv -.->|read-only| Policy

    Policy --> Oracles
    Policy --> Sandbox
    Policy --> Router
    Policy --> Active

    Oracles ==>|verified verdicts| BB
    Active ==>|mandatory CP-5| CP

    classDef human fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#f8fafc
    classDef control fill:#1e293b,stroke:#64748b,stroke-width:2px,color:#f8fafc
    classDef discovery fill:#7f1d1d,stroke:#f87171,stroke-width:1.5px,color:#fef2f2
    classDef defense fill:#064e3b,stroke:#34d399,stroke-width:1.5px,color:#ecfdf5
    classDef remed fill:#78350f,stroke:#fbbf24,stroke-width:1.5px,color:#fffbeb
    classDef advisory fill:#4c1d95,stroke:#c084fc,stroke-width:1.5px,stroke-dasharray:5 3,color:#faf5ff
    classDef policy fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f0f9ff
    classDef exec fill:#1e3a5f,stroke:#60a5fa,stroke-width:1.5px,color:#eff6ff

    class Human human
    class Orch,BB,CP control
    class Disco discovery
    class Verify defense
    class Remed remed
    class Adv advisory
    class Policy policy
    class Oracles,Sandbox,Router,Active exec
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
