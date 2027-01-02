[![CI](https://github.com/juan-s001/jamie/actions/workflows/ci.yml/badge.svg)](https://github.com/juan-s001/jamie/actions/workflows/ci.yml) [![Self-Scan](https://github.com/juan-s001/jamie/actions/workflows/self-action.yml/badge.svg)](https://github.com/juan-s001/jamie/actions/workflows/self-action.yml) [![PyPI](https://img.shields.io/pypi/v/jamie-swarm.svg)](https://pypi.org/project/jamie-swarm/) [![Python 3.12+](https://img.shields.io/pypi/pyversions/jamie-swarm.svg)](https://pypi.org/project/jamie-swarm/) [![Core Deps: 2](https://img.shields.io/badge/core_deps-2_(pydantic%20%2B%20PyYAML)-2ea44f.svg)](pyproject.toml) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

# Jamie

**A deterministic, fail-closed security engineering swarm and DevSecOps CLI — with non-LLM verification oracles, HMAC-signed human checkpoints, an inbound MCP server, and a SHA-256 hash-chained audit ledger.**

Drop `jamie scan` into your terminal or CI pipeline for zero-config Python SAST + IaC + SARIF 2.1.0, attach `jamie mcp` directly to Claude Code or Cursor, or run formal signed `jamie run` / `jamie resume` missions where a plain Python state machine and non-LLM oracles decide every transition — never an LLM.

Python 3.12+ standard library first, with **strictly 2 runtime dependencies** (`pydantic` and `PyYAML`). Model-agnostic (Ollama, vLLM, OpenAI-compatible, Anthropic, Gemini) with automatic secret, canary, and private-IP redaction before anything leaves your machine.

**Docs:** [Quickstart](#quickstart-30-seconds) · [MCP Server](#use-in-claude-code--cursor-mcp) · [GitHub Action](#use-in-github-actions) · [Docker](#docker-ghcr) · [Benchmarks](#benchmarks--verification-suites) · [Three-Layer Stack](#three-layer-stack-purpleguard--jamie--doorkeeper) · [Architecture](#architecture) · [Status](docs/STATUS.md) · [Design](docs/DESIGN.md) · [Security](SECURITY.md)

> **Current scope (`v0.3.0` → [docs/STATUS.md](docs/STATUS.md))**: Proactive white-box hunting (`jamie hunt`, `jamie watch`, `jamie chains` with multi-language Context Graph, 5 pluggable YAML chain playbooks, Red-vs-Skeptic multi-model arena, and offline-first CVE reachability), zero-config `jamie scan`, `jamie mcp` stdio server, dogfooded composite GitHub Action, `jamie run --lab` closed-loop oracle/gate proof, optional path-guarded `jamie resume --models` worktree patching, and hardened non-root GHCR Docker image. Verdicts explicitly separate `oracle_verified`, `command_attested` (with `JAMIE_VERIFY_NONCE` + script SHA-256), and `architectural_risk`.

---

## Quickstart (30 Seconds)

Works on **Linux, macOS, and Windows** (Python 3.12+, zero API keys, zero Docker required for discovery & CLI):

```bash
# Install from PyPI (or `pip install jamie-swarm`)
pipx install jamie-swarm

# 1. Verify environment (and optionally check a RoE window)
jamie doctor

# 2. Zero-config DevSecOps scan (SAST + route/authz + IaC + SARIF 2.1.0)
jamie scan . --fail-on high
jamie scan . --format sarif --output jamie.sarif --fail-on none

# 3. Zero-config signed mission demo (writes report.md + report.sarif + verified SQLite audit DB)
jamie demo --output-dir ./jamie-demo-out
```

Run the **5-run closed-loop lab proof** from a checkout (3 non-LLM predicates, real `git apply` diff, standalone `pytest` failing pre-patch and passing post-patch, 30 live HTTP replay probes/run, signed `CP-4`, 69 MAC-verified audit events):

```bash
git clone https://github.com/juan-s001/jamie.git && cd jamie
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

jamie run --lab --runs 5
```

---

## Use in Claude Code / Cursor (MCP)

`jamie mcp` is a **pure-stdlib JSON-RPC 2.0 stdio server** (zero external MCP SDK dependencies) exposing 5 fail-closed tools to IDE agents: `jamie_scan`, `jamie_run_lab`, `jamie_status`, `jamie_audit_verify`, and `jamie_report`.

Drop into `claude_desktop_config.json`, `.cursor/mcp.json`, or your MCP client config:

```json
{
  "mcpServers": {
    "jamie": {
      "command": "jamie",
      "args": ["mcp"]
    }
  }
}
```

---

## Use in GitHub Actions

Jamie ships a composite action at [`.github/actions/jamie-scan/action.yml`](.github/actions/jamie-scan/action.yml) and dogfoods it on its own `src/` on every push ([`self-action.yml`](.github/workflows/self-action.yml)):

```yaml
- uses: juan-s001/jamie/.github/actions/jamie-scan@v0.2.1
  with:
    target: src
    fail-on: high
    sarif-file: jamie-results.sarif
```

---

## Docker (GHCR)

Multi-stage `python:3.12-slim` image running as non-root `uid 10001`, tested with `--read-only`:

```bash
docker run --rm --read-only --tmpfs /tmp ghcr.io/juan-s001/jamie:0.2.1 doctor
docker run --rm --read-only --tmpfs /tmp -v "$PWD:/workspace:ro" ghcr.io/juan-s001/jamie:0.2.1 scan /workspace --fail-on high
```

---

## Benchmarks & Verification Suites

All suites are reproducible locally and gated in CI on every push across **Ubuntu 3.12/3.13, macOS 3.12, and Windows 3.12** ([BENCHMARK.md](BENCHMARK.md)):

| Suite | Scope | Precision | Recall | FPR | Notes |
| --- | --- | ---: | ---: | ---: | --- |
| **50-Case Python CWE Benchmark** *(headline)* | 25 vuln / 25 safe across 6 CWEs (`external_python_cwe50_v1.yaml`) | **0.9167** | **0.8800** | **0.0800** | Includes 3 named interprocedural/dynamic-dispatch misses & 2 named FPs ([BENCHMARK.md §1](BENCHMARK.md)) |
| **Closed-Loop Lab Proof** (`jamie run --lab --runs 5`) | 4-endpoint lab, 3 non-LLM predicates, `git apply`, standalone `pytest` | **3/3** | **3/3** | **0** | 5/5 runs pass: fail pre-patch → pass post-patch, 30 live HTTP replay probes/run, 69/69 MAC-verified events |
| **20-Case Deterministic Regression Suite** | In-repo rule regression (`frozen_cwe_corpus_v1.yaml`) | `1.0000` | `1.0000` | `0.0000` | 100% 5-run determinism (~77 ms); regression gate only, not an external benchmark |
| **Adversarial Safety Suite** | Prompt injection, HMAC/nonce forgery, chain/MAC tamper, SSRF, secret redaction | **0 leaks** | **100% blocked** | — | `tests/test_adversarial_safety.py`, linked from [SECURITY.md](SECURITY.md) |

---

## Deterministic vs. Probabilistic Boundary

- **Deterministic control plane (zero LLM)**: Finding state machine (`CANDIDATE → HYPOTHESIS → VERIFIED → REMEDIATING → PATCH_CANDIDATE → REPLAY_BLOCKED → AWAITING_APPROVAL → CLOSED`), RoE HMAC signing & UTC window checks, SWE path guards (`validate_patch_candidate_paths` + `git_file_has_substantive_diff`), non-LLM verification & function-scoped replay oracles, mission-key-bound HMAC checkpoints (`CP-1`–`CP-6`), and SHA-256 hash-chained + MAC-authenticated audit log.
- **Probabilistic layer (strictly optional & bounded)**: Pass `--models models.yaml` to enable per-role LLM triage (`security_engineer`), fail-closed JSON peer review (`reviewer_engineer` on a distinct model profile), executive briefs (`manager`), or path-guarded worktree patching (`jamie resume --models`). Every outbound prompt passes through `Redactor` + `SecretsVault`, and no LLM output can transition a finding to `VERIFIED` or `CLOSED`.

---

## Three-Layer Stack: PurpleGuard → Jamie → Doorkeeper

Jamie sits as the **mission-orchestrator layer** between two sibling projects, with optional pure-stdlib adapters and fail-closed fallbacks (zero extra dependencies):

| Layer | Project | Role | Jamie Integration |
| --- | --- | --- | --- |
| **1. Find** | **[PurpleGuard](https://github.com/juan-s001/purpleguard-code-review)** | 7-engine local-first AppSec (SAST, Secrets, IaC, SCA/SBOM, DAST, IAST, Pentest) | `--sast-backend purpleguard` ([`PurpleGuardAdapter`](src/jamie/adapters/purpleguard.py), falls back to built-in AST SAST) |
| **2. Verify & Remediate** | **Jamie** *(this repo)* | Closed-loop mission orchestrator, non-LLM oracles, signed checkpoints, audit ledger | Standalone zero-config core + `jamie mcp` + GitHub Action |
| **3. Enforce** | **[Doorkeeper](https://github.com/juan-s001/doorkeeper)** | OS-enforced MCP security proxy (Seatbelt/Landlock) & DNS-pinned egress gateway | [`DoorkeeperClient`](src/jamie/adapters/doorkeeper.py) (fail-closed fallback to built-in `EgressGuard`) |

### How Jamie Compares
- **vs. Strix / Shannon**: Those let LLMs steer pentest execution and self-report success; Jamie puts a zero-LLM state machine, signed RoE enforcement, and non-LLM oracles in charge so agents cannot self-certify findings or bypass policy.
- **vs. ARTEX**: ARTEX (AGPL) specializes in offensive recon and attack-path automation; Jamie is Apache-2.0, unifies offensive verification + Blue Team detection + SWE/Quality/Test gates in one control plane, and integrates external tools strictly across process/network boundaries.
- **vs. Standalone SAST/DAST scanners**: Scanners emit static lists; Jamie pairs discovery with hash-chained + MAC-verified audit trails, key-bound human checkpoints, substantive-diff enforcement, and function-scoped replay verification.

---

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

    Oracles ==>|MAC-signed verdicts| BB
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

### Specialist Roster (1 Orchestrator + 10 Core Agents)

| Role | Access | Responsibility |
| --- | --- | --- |
| **Orchestrator** | Control Plane | Zero-LLM state machine, canonical dedup, retry/rework caps, crash recovery |
| **Security Engineer** | Discovery | Python AST SAST, route/authz inventory, optional `PurpleGuardAdapter`, remediation specs |
| **Security Systems Engineer** | Discovery | STRIDE threat models, IaC checks (Dockerfile, K8s, Terraform, Compose), `CP-1`/`CP-3` |
| **Red Team** | Strategy | Attack-Surface Graph, stigmergic prioritization/decay, static-vs-dynamic reconciliation |
| **Pen Tester** | Verification | Non-LLM verification oracles (`canary_row`, `oob_canary`, `cross_identity_differential`) & replay |
| **Blue Team** | Defense | Detection-as-Code rules validated against external telemetry corpora + UDP DNS canary listener |
| **SWE Agent** | Remediation | Scoped worktree patches (blocked from tests, CI, configs, startup hooks; substantive diff required) |
| **Test Engineer** | Verification | Regression tests + diff-scoped Python AST mutation testing |
| **Quality Engineer** | Quality | Deterministic AST syntax, cyclomatic complexity, and bare-`except` gates |
| **Reviewer Engineer** | *Read-Only* | Fail-closed JSON peer review on a distinct model profile; cannot change state |
| **Manager** | *Read-Only* | Mission summaries and human checkpoint briefs; cannot execute tools |

Three additional opt-in specialists ship as YAML configs (off by default): `supply_chain_engineer`, `forensics_analyst`, and `compliance_analyst`.

---

## Full CLI Reference

```bash
# Daily DevSecOps & IDE
jamie scan [target] [--format text|json|sarif] [--fail-on critical|high|medium|low|none] [--sast-backend builtin|purpleguard] [--output file]
jamie mcp                                                        # Pure-stdlib JSON-RPC 2.0 stdio server
jamie demo --output-dir ./jamie-demo-out [--json]                # Zero-config signed demo
jamie run --lab [--runs 5] [--json]                              # Closed-loop lab oracle/gate proof
jamie doctor [--models configs/models.example.yaml] [--roe configs/roe.lab.yaml]

# Signed Missions, Checkpoints & Evidence-Driven Resume
jamie roe sign --roe ./configs/roe.lab.yaml --out ./roe.signed.yaml --hmac-key-env JAMIE_ROE_KEY --window-days 90
jamie run --roe ./roe.signed.yaml --target ./app --db ./jamie.db --hmac-key-env JAMIE_ROE_KEY [--models ./configs/models.example.yaml]
jamie checkpoints list --db ./jamie.db --mission <id> [--pending]
jamie checkpoints resolve --db ./jamie.db --mission <id> --id <cp_id> --action APPROVE --actor human:you --hmac-key-env JAMIE_ROE_KEY
jamie resume --roe ./roe.signed.yaml --target ./app --db ./jamie.db --hmac-key-env JAMIE_ROE_KEY \
  --verify-cmd "python scripts/repro.py {file} {line} {cwe}" [--test-cmd "pytest -q"] [--models ./configs/models.example.yaml]
jamie audit verify --db ./jamie.db --hmac-key-env JAMIE_ROE_KEY
jamie report --db ./jamie.db --mission <id> --format markdown|json|sarif [--output report.sarif]

# Proactive White-Box AI Hunt & Incremental Watch (see docs/PROACTIVE_GUIDE.md)
jamie chains list [--chains-dir ./my-chains]
jamie hunt [target] [--chains-dir ./my-chains] [--invariants ./invariants.yaml] [--osv-dir ./osv | --osv-online] [--models ./models.yaml] [--max-budget-usd 2.0] [--json]
jamie watch [target] --state-db .jamie/watch_state.db --once [--chains-dir ./my-chains] [--invariants ./invariants.yaml] [--osv-dir ./osv] [--models ./models.yaml] [--json]
```

> `--verify-cmd` receives per-finding context via `JAMIE_FINDING_{ID,CWE,FILE,LINE,SINK,FUNCTION}` + a fresh `JAMIE_VERIFY_NONCE` (and `{finding_id}`, `{cwe}`, `{file}`, `{line}`, `{sink}`, `{function}`, `{verify_nonce}` placeholders). To mark a finding `VERIFIED`, the verifier must **both** exit `0` and emit `JAMIE_VERIFIED:<JAMIE_FINDING_ID>:<JAMIE_VERIFY_NONCE>` on stdout (so no-ops like `true`, `echo ok`, `python3 -c pass`, or `sh -c true` fail closed). The verifier's command hash and script SHA-256 are recorded inside the MAC-signed `ORACLE_PASSED` audit event.

---

## Docs & License

- [Proactive White-Box AI Guide](docs/PROACTIVE_GUIDE.md) · [Implementation Status (What Works Today vs. Roadmap)](docs/STATUS.md) · [Benchmarks](BENCHMARK.md) · [Architecture & Design (v1.2)](docs/DESIGN.md) · [Decisions (ADR-001)](docs/DECISIONS.md) · [Ecosystem Analysis](docs/ECOSYSTEM_ANALYSIS.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)
- Licensed under the [Apache License 2.0](LICENSE).
