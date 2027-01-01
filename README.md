# Jamie — Deterministic, Fail-Closed Security Agent Swarm

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB.svg)](pyproject.toml)
[![Core Deps: 2](https://img.shields.io/badge/core_deps-2_(pydantic%20%2B%20PyYAML)-2ea44f.svg)](pyproject.toml)
[![CI](https://github.com/juan-s001/jamie/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)

**Jamie** is a Python 3.12+ security engineering swarm for AppSec and DevSecOps teams that combines deterministic static/IaC/detection analysis, non-LLM verification oracles, and HMAC-signed human checkpoints (`CP-1`–`CP-6`) on a tamper-evident SHA-256 audit ledger.

> **Current scope (`v0.2.1` → see [docs/STATUS.md](docs/STATUS.md))**: Zero-config `jamie scan` (AST SAST, route/authz, IaC, SARIF 2.1.0, optional PurpleGuard/Doorkeeper adapters), `jamie mcp` pure-stdlib JSON-RPC server for Claude Code/Cursor, dogfooded composite GitHub Action (`.github/actions/jamie-scan`), `jamie run --lab` closed-loop oracle/gate proof (checked-in diff + standalone `pytest` + 3 non-LLM predicates + replay + signed `CP-4`), optional path-guarded `jamie resume --models` LLM worktree patching, 50-case Python CWE benchmark (`0.88` recall / `0.08` FPR with named misses in `BENCHMARK.md`), and hardened non-root Docker image (`ghcr.io/juan-s001/jamie`). In `jamie resume`, verification (`--verify-cmd` parameterized per finding), substantive non-comment patching, function-scoped replay, and Tier 3 containment **fail closed** unless backed by real evidence.

## Why Jamie?

Most security tooling is fragmented: one tool scans code, another tests endpoints, a third writes alerts, and engineers are left stitching the pieces together by hand. On the flip side, giving an LLM free rein over a repo or network is a bad idea.

Jamie takes a middle path:
- **Deterministic control plane**: An LLM never decides state transitions, budgets, or whether a finding is "verified." A plain Python state machine and non-LLM oracles handle that.
- **Small dependency footprint**: Python 3.12+ standard library first, with only two runtime dependencies (`pydantic` and `PyYAML`).
- **Model-agnostic**: Works with local models (Ollama, vLLM) or hosted APIs (OpenAI-compatible, Anthropic, Gemini), with automatic secret and canary redaction before anything leaves your machine.
- **Human checkpoints (`CP-1`–`CP-6`)**: Risky or irreversible steps pause for explicit, key-bound HMAC human approval and fail closed on timeout or wrong keys.

### How Jamie Compares
- **vs. Strix / Shannon**: Those focus on LLM-driven autonomous pentesting where models steer execution; Jamie puts a zero-LLM state machine, signed RoE enforcement, and non-LLM oracles in charge so agents cannot self-certify findings or bypass policy.
- **vs. ARTEX**: ARTEX (AGPL) specializes in offensive recon and attack-path automation; Jamie is Apache-2.0, unifies offensive + Blue Team detection + remediation/quality gates in one control plane, and integrates external tools strictly across process/network boundaries.
- **vs. Single-purpose SAST/DAST scanners**: Scanners emit static lists; Jamie pairs discovery with hash-chained audit trails, human-in-the-loop checkpoints, secret-redacted multi-model triage, and fail-closed replay verification.

### Three-Layer Stack: PurpleGuard → Jamie → Doorkeeper
Jamie sits as the **mission-orchestrator layer** between two sibling projects: **[PurpleGuard](https://github.com/juan-s001/purpleguard-code-review)** finds vulnerabilities in code (SAST/secrets/IaC/SCA), **Jamie** orchestrates oracle-verified remediation and human-gated patching on a hash-chained ledger, and **[Doorkeeper](https://github.com/juan-s001/doorkeeper)** enforces runtime policy and egress boundaries. Jamie deliberately ships lightweight stdlib-only built-in SAST, redaction, and egress guards so `jamie demo` runs standalone with zero sibling installs (see [docs/DECISIONS.md](docs/DECISIONS.md)).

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

## Agents

Jamie runs **1 deterministic orchestrator** plus **10 core specialist agents**, all communicating through a SHA-256 hash-chained blackboard:

- **Orchestrator**: Drives the mission and finding state machines, deduplicates findings, enforces budgets, and handles crash recovery.
- **Security Engineer**: Scans Python routes/authz via `ast`, triages static findings, and writes remediation specs.
- **Security Systems Engineer**: Builds STRIDE threat models, drafts ADRs, checks IaC (Dockerfiles, Kubernetes, Terraform), and raises `CP-1`/`CP-3` checkpoints for architectural tradeoffs.
- **Red Team**: Maps the attack surface into a graph, prioritizes targets with stigmergic scoring/decay, and reconciles static vs. dynamic leads.
- **Pen Tester**: Verifies candidate findings through deterministic oracles and replays probes against patches.
- **Blue Team**: Writes and validates detection rules against benign + alert telemetry corpora, with a stdlib UDP DNS canary listener.
- **SWE Agent**: Implements scoped fixes inside isolated git worktrees (blocked from touching tests or build configs).
- **Test Engineer**: Writes regression tests and runs diff-scoped Python `ast` mutation testing to make sure tests actually catch regressions.
- **Quality Engineer**: Runs deterministic AST checks for syntax, cyclomatic complexity, and bare `except` blocks.
- **Reviewer Engineer** *(advisory only)*: Reviews diffs for edge cases and scope drift without permission to change state or merge code.
- **Manager** *(advisory only)*: Summarizes mission state and prepares checkpoint briefs for humans.

Three additional specialists are included as **opt-in YAML configs** (off by default to keep runs focused): `supply_chain_engineer`, `forensics_analyst`, and `compliance_analyst`.

## Safety & Guardrails

- **Proof before claims**: A finding only moves to `VERIFIED` when a non-LLM oracle (`canary_row`, `oob_canary`, `cross_identity_differential`, IaC, Detection, or Quality) confirms it.
- **Locked-down execution**: Containers run with `--network none` or `--internal` zero-egress bridges, `--cap-drop ALL`, `--read-only`, non-root users, and optional `runsc` (gVisor) or `kata-runtime`.
- **Tamper-evident audit log**: Every event on the SQLite WAL (or PostgreSQL) blackboard is SHA-256 hash-chained and verifiable with `jamie audit verify`.
- **Tier 3 Active Defense**: Containment playbooks require at least two independent telemetry signals, HMAC signatures, a dry-run check, explicit human `CP-5` approval (with nonce replay protection), and automatic TTL rollback.

## Try It in 5 Minutes (Zero API Keys, Zero Docker)

You'll need **Python 3.12+** (Linux, macOS, or Windows via WSL2). Docker is optional for deterministic discovery and required only for container sandboxes.

```bash
# Install from PyPI (or use `pip install jamie-swarm`)
pipx install jamie-swarm

# 1. Verify local environment
jamie doctor

# 2. Run the zero-config deterministic demo
jamie demo --output-dir ./jamie-demo-out
```

Or install from source for development:

```bash
git clone https://github.com/juan-s001/jamie.git && cd jamie
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Expected output:

```text
Jamie Demo Complete (jamie-demo)
  Target:              .../lab/app
  Mission Status:      PAUSED_ON_CHECKPOINT
  Candidates Found:    1
  IaC Findings:        ...
  Blue Team Rules OK:  1
  Pending CP-4 Gates:  1
  Audit Chain & MACs:  VALID (... events)
  Markdown Report:     jamie-demo-out/report.md
  SARIF 2.1.0 Report:  jamie-demo-out/report.sarif
```

```bash
# Run the full test & adversarial safety suite
pytest -v
```

## CLI Commands

Live `jamie run` missions require a signed, in-window `roe.yaml` whose `scope.repos` covers `--target` (use `jamie roe sign` to sign a local lab config, or pass `--dry-run` for offline checks). Deterministic stages (AST SAST + route/authz inventory, IaC checks, Attack-Surface Graph, AST quality gates, Blue Team detection validation, and hash-chained audit logging) run with zero API keys; pass `--models` to enable per-role LLM routing (`security_engineer`, `reviewer_engineer`, `manager`) with automatic secret, canary, and private IP/host redaction.

```bash
jamie doctor [--models ./configs/models.example.yaml]
jamie roe sign --roe ./configs/roe.lab.yaml --out ./roe.signed.yaml --hmac-key-env JAMIE_ROE_KEY
jamie run --roe ./roe.signed.yaml --target ./lab/app --db ./jamie.db --hmac-key-env JAMIE_ROE_KEY [--models ./configs/models.example.yaml] [--telemetry-corpus ./configs/telemetry_corpus.yaml]
jamie status --db ./jamie.db --mission jamie-local-lab
jamie checkpoints list --db ./jamie.db --mission jamie-local-lab [--pending]
jamie checkpoints resolve --db ./jamie.db --mission jamie-local-lab --id <cp_id> --action APPROVE --actor human:you --hmac-key-env JAMIE_ROE_KEY
jamie resume --roe ./roe.signed.yaml --target ./lab/app --db ./jamie.db --hmac-key-env JAMIE_ROE_KEY [--verify-cmd "pytest -q tests/test_repro.py"] [--test-cmd "pytest -q"]
jamie audit verify --db ./jamie.db --hmac-key-env JAMIE_ROE_KEY
jamie report --db ./jamie.db --mission jamie-local-lab --format markdown|json|sarif [--output report.sarif]
```

## Docs

- [Implementation Status (What Works Today vs. Roadmap)](docs/STATUS.md)
- [Benchmarks (Frozen CWE Corpus & Adversarial Safety)](BENCHMARK.md)
- [Architecture & Design Document (v1.2)](docs/DESIGN.md)
- [Ecosystem Analysis](docs/ECOSYSTEM_ANALYSIS.md)
- [Security Policy & Adversarial Matrix](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

[Apache License 2.0](LICENSE)
