# Jamie — Autonomous Active Defense & Hardening Swarm (Design Document)

> **Project**: **Jamie** (`jamie`)  
> **Category**: Model-Agnostic, Closed-Loop Active Defense & Hardening Swarm  
> **Scope**: Software, System Architecture, Infrastructure-as-Code, and Runtime Detection/Response

---

## 1. Vision & Core Principles

Most security AI tools split into two disconnected worlds: **offensive pentest agents** that find bugs (occasionally suggesting patches) and **isolated SOC/Blue Team bots** that triage alerts.

This system unifies both into a single **runnable, model-agnostic, closed-loop Active Defense & Hardening Swarm**. Given a software repository, system architecture/IaC, staged service, or runtime alert stream, a coordinated swarm of specialist agents continuously:
1. **Models** the attack surface, trust boundaries, and architecture risks.
2. **Attacks & Proves** real exploit chains using deterministic, non-LLM verification oracles.
3. **Defends & Detects** by authoring and validating Detection-as-Code rules and containment playbooks.
4. **Remediates & Hardens** by writing idiomatic code/IaC patches, regression tests, and architectural ADRs—then re-verifies that the exploit is blocked and telemetry fires.

### Non-Negotiable Design Principles
- **Model-Agnostic & Sovereign-First**: Any agent can run on any cloud LLM (Gemini, Claude, OpenAI, Bedrock, OpenRouter) or fully local/air-gapped models (Ollama, vLLM, LM Studio) with automatic secret redaction and provider-safeguard fallbacks.
- **Deterministic Proof Over LLM Opinion**: "No oracle proof, no verified finding." Exploits, patches, and detection rules are verified by deterministic non-LLM oracles—never self-certified by an agent.
- **Stigmergic Swarm, Not a Rigid Pipeline**: Agents coordinate reactively through a typed, priority-weighted Blackboard so attack chains and defensive responses emerge concurrently.
- **Defense-in-Depth Guardrails**: Rules of Engagement (RoE), egress controls, container brokering, privilege separation, and prompt-injection isolation are enforced *outside* the LLM.
- **Deployable Everywhere**: Runs as a local CLI/Docker stack, a diff-scoped CI/CD gate (SARIF 2.1.0), an MCP server driven by coding agents, or a persistent event-driven active-defense service.

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    Triggers["Triggers: CLI · CI/CD PR · SIEM Alert · Inbound MCP · --lab"] --> Orch["Mission Orchestrator & Scheduler"]
    RoE["RoE Policy Engine & Privilege Guard"] -.->|"Enforces scope & Tier 0-3"| Orch
    RoE -.->|"Fail-closed validation"| ToolGW["Tool & MCP Gateway"]
    HITL["Human Decision Checkpoints (CP-1..CP-6 · Pause/Resume)"] <-->|"Approvals, guidance & risk sign-off"| Orch

    subgraph Swarm["Stigmergic Security & Engineering Agent Swarm"]
        direction TB
        subgraph SecOff["Discovery & Offense"]
            SysEng["Security Systems Eng"]
            Red["Red Team"]
            Pen["Pen Tester"]
        end
        subgraph SecDef["Defense & Remediation"]
            Blue["Blue Team"]
            SecEng["Security Engineer"]
            SWE["SWE Agent"]
        end
        subgraph Assurance["Quality, Testing & Review"]
            TestEng["Test Engineer"]
            QE["Quality Engineer"]
            Reviewer["Reviewer Engineer"]
        end
    end

    Orch <-->|"Lifecycle, budgets & checkpoints"| Swarm
    Monitor["Execution Monitor (Mentor) & AST Compactor"] -.->|"Breaks loops & bounds context"| Swarm
    Swarm <-->|"Typed artifacts + trigger predicates"| BB[("Stigmergic Blackboard & Attack-Surface Graph")]

    Swarm -->|"Capability profiles"| Router["Model-Agnostic Router + Secret Scrubber"]
    Router --> LLMs["Cloud / Local LLMs (Gemini, Claude, OpenAI, Ollama, vLLM)"]

    Swarm -->|"Scoped tool calls"| ToolGW
    ToolGW --> Broker["Filtering Docker Broker (Pinned Sandbox Images)"]
    ToolGW --> Oracles["Non-LLM Verification Oracles (Exploit · Test · Quality · Detection · IaC)"]
    ToolGW --> OutMCP["Outbound MCP & Vendor-Neutral Adapters (SIEM · EDR · Git · Scanners)"]

    BB --> Outputs["Deliverables: PRs · SARIF 2.1.0 · Sigma/Falco Rules · ADRs · Audit Ledger"]
```

---

## 3. Agent Roster & Trigger Predicates

Each agent is declaratively defined (YAML + prompt + scoped tool allowlist + model capability profile) and wakes up when matching Blackboard predicates are satisfied.

| Agent | Mandate | Wakes On (Blackboard Predicates) | Primary Outputs | Default Model Profile |
| :--- | :--- | :--- | :--- | :--- |
| **Orchestrator (Mission Lead)** | Loads `roe.yaml`, initializes targets, manages budgets, reconciles duplicates, coordinates Human Checkpoints | Mission start, checkpoint trigger, escalation, budget threshold | `MissionPlan`, reconciled queues, checkpoint briefs, final reports & SARIF | `fast_structured` |
| **Security Systems Engineer** | Threat modeling (STRIDE), trust-boundary & data-flow mapping, IaC/K8s/IAM/network hardening | New `TargetAsset`, repo/IaC change, `VerifiedFinding` with architectural root cause | `ThreatModel`, `AttackSurfaceNode`, `HardeningADR`, IaC policy findings | `deep_reasoning` |
| **Red Team Agent** | Adversarial strategy (MITRE ATT&CK), chaining low-severity issues into full attack paths, evasion testing | Updated `ThreatModel`, new `Asset` / `Credential` / `Finding` | Prioritized `AttackPath`, `Hypothesis`, evasion scenarios | `deep_reasoning` |
| **Pen Test Agent** | Technical validation, sandboxed PoC development, API/authz/browser/fuzz testing, post-patch replay | Queued `Hypothesis`, `Patch` ready for re-verification | `VerificationProof` (via Exploit Oracle), reproducible PoC | `code_precision` |
| **Blue Team Agent** | Detection engineering (Sigma, Falco, Wazuh, SIEM queries), telemetry gap analysis, active containment playbooks | `AttackPath`, `VerifiedFinding`, live SIEM alert | `DetectionRule`, `ContainmentPlaybook`, telemetry coverage matrix | `fast_structured` / `deep_reasoning` |
| **Security Engineer** | AppSec code/dependency/crypto/secrets analysis, SAST/SCA triage, root-cause remediation specs | New source repo, `VerifiedFinding`, new CVE/SBOM alert | Prioritized `Finding` (CWE/OWASP/CVSS), `RemediationSpec` | `code_precision` |
| **SWE Agent** | Idiomatic patch implementation, refactoring vulnerable patterns, build execution in isolated git worktree | Approved `RemediationSpec`, `ReviewFeedback`, failing test feedback | `Patch` (diff/branch) | `code_precision` |
| **Test Engineer** | Authors deterministic security regression, unit, integration, fuzz, and negative/edge-case tests; enforces coverage & non-flakiness | `RemediationSpec`, `CandidatePatch` | `TestSuitePatch`, coverage delta, deterministic test verification | `code_precision` |
| **Quality Engineer** | Evaluates maintainability, complexity, lint/type gates, performance/latency regressions, backwards compatibility, and release readiness | `CandidatePatch` with green tests, IaC/config diffs | `QualityReport` (pass/fail gates, perf/complexity/debt checks) | `fast_structured` |
| **Reviewer Engineer** | Independent adversarial code, IaC, and detection-rule reviewer; checks for fix bypasses, unintended side effects, scope creep, and repo conventions | `CandidatePatch` passing Test & Quality gates, `DetectionRule`, `HardeningADR` | `ReviewVerdict` (`APPROVED` / `CHANGES_REQUESTED`), inline review comments | `deep_reasoning` |

> [!TIP]
> **Declarative Extensibility**: Additional specialists (*Cloud IAM Auditor*, *Supply Chain / SBOM Analyst*, *Cryptography Reviewer*, *Compliance Mapper*) drop in as YAML configs with their own trigger predicates and tool allowlists—no orchestrator rewrites needed.

---

## 4. Stigmergic Blackboard & Closed-Loop Workflow

### Dual-Track Recon + Reconciliation
To combine white-box depth with black-box realism:
1. **Track A (Static & Architectural)**: Security Systems Engineer + Security Engineer map architecture, trust boundaries, IaC, data flows, SAST/SCA, and secrets.
2. **Track B (Dynamic & Runtime)**: Recon tools + Red Team probe exposed interfaces, API contracts (OpenAPI/GraphQL/Postman), and runtime behavior.
3. **Finding Reconciliation**: Both tracks merge onto the Blackboard, deduplicating by `(asset, root_cause, CWE)` before dispatching to exploitation and defense.

### Pheromone Priority & Decay
- Every Blackboard node (`Hypothesis`, `AttackPath`, `Finding`) carries a **priority weight** boosted by corroborating evidence (e.g., reachable endpoint + high-value asset + known CVE) and **decays over time** or after failed attempts so dead-end paths terminate automatically.

### The Closed-Loop Active Defense Cycle

```mermaid
sequenceDiagram
    participant H as Human Checkpoints
    participant BB as Blackboard & Graph
    participant Sys as Sec Systems Eng
    participant Red as Red Team
    participant Pen as Pen Tester
    participant Or as Verification Oracles
    participant Blue as Blue Team
    participant Sec as Security Eng
    participant SWE as SWE Agent
    participant Test as Test & Quality Eng
    participant Rev as Reviewer Eng

    par Dual-Track Discovery
        Sys->>BB: Write ThreatModel, IaC risks & Attack Surface Graph
    and
        Sec->>BB: Write SAST/SCA/Secrets candidates
    end
    BB-->>H: CP-1 (Optional): Scope & Threat Model sign-off

    BB-->>Red: Wake on AttackSurface + Candidates
    Red->>BB: Publish chained AttackPaths & Hypotheses

    BB-->>H: CP-2 (If intrusive): Approve active exploit PoC
    BB-->>Pen: Wake on approved Hypothesis
    Pen->>Or: Execute PoC in isolated sandbox
    Or-->>BB: Deterministic Exploit Proof -> VERIFIED Finding

    par Concurrent Active Defense & Remediation
        BB-->>Blue: Wake on VERIFIED Finding + AttackPath
        Blue->>Or: Replay PoC against Sigma/Falco/SIEM rule harness
        Or-->>BB: Confirmed DetectionRule + ContainmentPlaybook
    and
        BB-->>Sec: Wake on VERIFIED Finding
        Sec->>BB: Write RemediationSpec
        BB-->>H: CP-3 (If breaking/architectural): Approve trade-off
        BB-->>Test: Write failing security regression test
        BB-->>SWE: Implement minimal patch in isolated git worktree
        SWE->>Test: Run full Test + Quality gates (coverage, lint, perf)
        Test->>Or: Execute Patch, Test & Quality Oracles
        Or-->>BB: Candidate Patch (Tests & Quality green)
    and
        BB-->>Sys: Wake if architectural root cause
        Sys->>BB: Write HardeningADR + IaC fix
    end

    BB-->>Rev: Independent adversarial review of Patch, Tests, IaC & Rules
    Rev-->>BB: ReviewVerdict (APPROVED or CHANGES_REQUESTED -> SWE)
    BB-->>Pen: Re-run original PoC against Reviewer-approved build
    Pen->>Or: Exploit Replay Oracle
    Or-->>BB: Exploit BLOCKED -> Ready for Human Gate

    BB-->>H: CP-4 / CP-5: Approve PR merge & any live containment
    H-->>BB: Approved -> PR opened & Finding CLOSED
```

---

## 5. Non-LLM Verification Oracles

No agent can self-declare success. Every state transition to `VERIFIED`, `APPROVED`, or `CLOSED` requires deterministic oracle checks:

| Oracle | Used By | Verification Mechanism | Pass Condition |
| :--- | :--- | :--- | :--- |
| **Exploit Oracle** | Pen Test | Out-of-band (OOB) callback server, HTTP differential assertion, timing/state delta, or sandboxed command output capture | Reproducible PoC triggers objective state change matching hypothesis |
| **Patch & Test Oracle** | Test Eng / SWE | Isolated git worktree build + new security regression test fails pre-patch & passes post-patch + existing unit/integration suite passes + repeat-run flake check | Zero regressions, non-flaky tests, and original exploit deterministically blocked on Pen Test replay |
| **Quality Gate Oracle** | Quality Eng | Linters, static type-checkers, cyclomatic complexity, diff size/scope checks, coverage delta, and micro-benchmark/latency regression checks | All configured quality & non-functional thresholds pass |
| **Detection-as-Code Oracle** | Blue Team | Replays captured attack traffic/telemetry against Sigma/Falco/Wazuh/SIEM rule engine + benign baseline traffic | Rule alerts on PoC traffic (True Positive) and stays silent on baseline (0 False Positives) |
| **IaC & Architecture Oracle** | Sec Systems Eng | Runs Checkov / OPA / Conftest / `terraform plan` / K8s schema validation against proposed IaC diff | Policy checks pass and blast-radius/privilege invariants hold |

---

## 6. Model-Agnostic LLM Layer, Context & Supervision

### 1. Unified Model Router
- Built on an internal `ModelRouter` interface backed by **LiteLLM** (plus native OpenAI-compatible HTTP adapter) supporting Gemini, Claude, OpenAI, Bedrock, Azure, OpenRouter, and local **Ollama / vLLM / LM Studio**.
- Agents request abstract **capability profiles** (`deep_reasoning`, `code_precision`, `fast_structured`, `local_private`) mapped in `models.yaml`.
- Enforces **strict structured outputs** (Pydantic / JSON Schema) for all Blackboard mutations, with automatic retry/repair and per-mission token & cost circuit breakers.

### 2. Data Sovereignty & Secret Scrubber
- Before any prompt leaves the host for a cloud LLM provider, a **reversible Redaction Filter** scrubs detected API keys, credentials, private keys, and configured internal hostnames/CIDRs into deterministic placeholders (bypassed when routing to `local_private` models).

### 3. Cyber-Safeguard Resilience
- Cloud providers occasionally apply real-time cyber filters that interrupt authorized security testing. The router detects policy refusals, logs them cleanly, and can fail over to a verified provider endpoint or local open-weight model configured in the fallback chain.

### 4. AST-Aware Context Compaction & Execution Monitor ("Mentor")
- **Context Compaction**: Preserves recent tool-call/response pairs intact, spills oversized raw outputs (nmap, Semgrep, HTTP bodies) to disk artifacts referenced by ID, and summarizes older sections within strict byte/token budgets.
- **Execution Monitor (Loop Breaker)**: Tracks per-agent tool call counts and repeated identical calls. When an agent stalls or loops (e.g., same tool >15x without Blackboard progress), the monitor invokes a **Mentor/Adviser pass** (optionally on a stronger reasoning model) that injects alternative strategy guidance or prunes the dead branch.

---

## 7. Security, Sandboxing & Trust Boundaries

### 1. Fail-Closed Rules of Engagement (`roe.yaml`)
Every run requires an explicit `roe.yaml` checked at the **Tool Gateway** (never entrusted to prompt instructions):
- **Allowlists**: Exact git repos, container images, staging URLs, domains, and CIDR ranges. Out-of-scope targets are hard-blocked.
- **Egress Guard**: Sandbox containers run on isolated Docker networks with zero internet egress unless explicitly allowlisted.
- **Rate Limits & Time Windows**: Enforced at the HTTP/tool proxy layer.

### 2. Hardened Sandbox Control Plane
- **Filtering Docker-Socket Broker**: Agents never touch raw `docker.sock`. Container requests pass through a broker service that permits only **pinned, allowlisted tool images** with strict CPU, memory, PID, and network caps (plus a Memory Governor).
- **Read-Only Repo Mount + Isolated Worktrees**: Analysis and offensive agents see the repository mounted read-only; only the SWE agent writes inside an isolated git worktree/branch.
- **Privilege Separation**: Separate auth tokens and scopes for Offensive, Defensive (SIEM/EDR), and Infrastructure/Git control planes.

### 3. Tiered Autonomy & Human Decision Checkpoints (HITL)

Jamie supports configurable **Human Decision Checkpoints** (`CP-1` through `CP-6`) declared in `roe.yaml`. When a task hits an enabled checkpoint, **only that branch suspends** (`WAITING_FOR_HUMAN` persisted on the Blackboard) while unrelated safe work continues—nothing is lost on pause or restart.

#### Autonomy Tiers
| Tier | Allowed Actions | Default Checkpoints Enabled |
| :--- | :--- | :--- |
| **Tier 0: Observe** | Read-only code, IaC, architecture, and log analysis; threat models & reports | Optional `CP-1` |
| **Tier 1: Propose** | Generates git branches/PRs, IaC diffs, Detection-as-Code rules, ADRs | `CP-3` (breaking changes), `CP-4` (PR merge) |
| **Tier 2: Sandbox Active** | Runs PoC exploits, fuzzers, test/quality suites, and rule replay inside ephemeral sandboxes | `CP-2` (intrusive PoCs), `CP-3`, `CP-4` |
| **Tier 3: Active Defense** | Live containment actions (WAF rule, IP block, token revoke, pod isolate, SIEM push) | All above + **mandatory `CP-5`** (unless pre-approved playbook) |

#### Checkpoint Catalog
| Checkpoint | Trigger Condition | Decision Brief Presented to Human |
| :--- | :--- | :--- |
| **CP-1: Scope & Threat Model** | Attack surface & STRIDE model complete | Discovered assets, trust boundaries, crown jewels, and proposed test plan |
| **CP-2: Active Exploitation** | Pen Test queues intrusive/stateful PoC | Target endpoint, payload summary, blast-radius estimate, sandbox isolation proof |
| **CP-3: Remediation & Architecture Trade-Off** | Breaking API/schema change, major dependency bump, or architectural ADR | Root cause, proposed options with pros/cons, compatibility impact |
| **CP-4: Pre-Merge / Release Gate** | Patch passes Test, Quality, Reviewer & Pen Test replay | Diff, Reviewer verdict, Test/Quality oracle scores, Detection-as-Code rules |
| **CP-5: Live Containment** | Blue Team proposes runtime defense action | Alert/evidence chain, exact containment action (WAF/IP/token/pod), rollback command |
| **CP-6: Escalation & Budget** | Retry limit hit, ambiguous business logic, or cost cap reached | Agent trace summary, mentor diagnosis, remaining budget |

#### Human Decision Actions & Fail-Closed Behavior
- **Actions**: `APPROVE`, `APPROVE_WITH_GUIDANCE` (injects human instructions onto the Blackboard), `REQUEST_CHANGES` (routes back to SWE/SecEng/Blue), `ACCEPT_RISK` (logs signed rationale to Audit Ledger and closes branch), or `ABORT`.
- **Fail-Closed Timeouts**: Unanswered checkpoints never auto-approve on timeout; they remain suspended or safely expire.
- **Delivery Channels**: Interactive CLI/TUI prompt, local/hosted Web UI approval queue, GitHub PR/Issue comment hooks, or Slack/Webhook cards.

### 4. Prompt-Injection Defense & Audit Ledger
- **4-Layer Isolation**: (1) Untrusted target data delimited from instructions, (2) Pydantic schema validation on outputs, (3) deterministic RoE policy enforcement at the Tool Gateway, (4) anomaly/exfiltration checks on outbound calls.
- **Immutable Audit Ledger**: Append-only JSONL/SQLite/Postgres log recording every LLM call (model, tokens, cost), tool invocation, oracle result, policy decision, and human checkpoint decision.

---

## 8. Integrations, Deployment & Built-In `--lab` Mode

### Bidirectional MCP & Developer Experience
- **Outbound MCP**: Connects to external security scanners (Semgrep, Trivy, Gitleaks, Checkov, Nuclei, Caido/Playwright), Git/GitHub, and cloud APIs.
- **Inbound MCP & `SKILL.md`**: Exposes the swarm itself as an MCP server and CLI so coding agents (Antigravity, Claude Code, Cursor) can trigger targeted audits, re-tests, or hardening runs.
- **Vendor-Neutral Defensive Interfaces**: Blue Team interacts only with abstract interfaces (`SIEMClient`, `EDRClient`, `CaseClient`, `SCMClient`)—making Elastic, Wazuh, Splunk, GitHub, and Jira swappable adapters.

### Deployment Modes
1. **Local CLI / Docker Compose**: `jamie run --target ./repo --roe ./roe.yaml --mode tier2` with live terminal TUI + local web viewer.
2. **CI/CD Gate**: Diff-scoped PR analysis and exploit validation, emitting **SARIF 2.1.0** (GitHub Code Scanning) and failing builds only on oracle-verified findings above threshold.
3. **Continuous Active Defense Service**: Resumable, event-driven daemon (FastAPI + worker queue + Postgres) reacting to commits, SBOM/CVE feeds, and SIEM alerts with a HITL approval UI/webhook.

### Built-In `--lab` Benchmark Mode
Ships with a self-contained, zero-egress Docker lab (vulnerable web/API app + intentionally flawed IaC + local log/Sigma/Wazuh sink) so operators and contributors can safely run, demo, and benchmark the complete **Threat Model -> Exploit -> Detect -> Patch -> Test/Quality/Review -> Re-Verify** loop in minutes on local or cloud models.

---

## 9. Proposed Tech Stack & Repository Layout

- **Core Language**: **Python 3.12+ (`asyncio`, `Pydantic v2`)** — unmatched security tooling, LiteLLM, MCP SDK, and rapid iteration.
- **Persistence**: **SQLite** (zero-config CLI/local) with clean repository abstraction to **PostgreSQL + pgvector** (deployed service) and optional **NetworkX / Neo4j** for the Attack-Surface Graph.
- **Sandbox**: Docker + custom lightweight **Docker Broker** proxy.
- **Observability**: OpenTelemetry + structured JSONL audit ledger + optional Langfuse.

```text
jamie/
├── src/jamie/
│   ├── core/          # Blackboard, Attack-Surface Graph, State Machine, Audit Ledger
│   ├── models/        # ModelRouter (LiteLLM + local), Secret Scrubber, Fallback chains
│   ├── supervision/   # Execution Monitor (Mentor), AST-aware Context Compactor, Budgets
│   ├── policy/        # RoE parser, fail-closed Scope & Egress Guard, Tier 0-3 enforcement
│   ├── checkpoints/   # Human Decision Checkpoints (CP-1..CP-6), Pause/Resume, Approval Queue
│   ├── agents/        # Declarative YAML loader + 10 core specialist agents
│   ├── oracles/       # Exploit, Patch/Test, Quality Gate, Detection-as-Code, and IaC Oracles
│   ├── tools/         # Tool Gateway, Docker Broker client, Bidirectional MCP server/client
│   ├── adapters/      # Vendor-neutral SIEM, EDR, SCM (GitHub), Scanner, Ticketing adapters
│   ├── reporting/     # SARIF 2.1.0, Markdown/PDF reports, ADRs, PR generator
│   └── cli/           # CLI entrypoints, TUI, local web viewer, --lab runner
├── configs/           # Default agent YAMLs, model profiles, example roe.yaml
├── lab/               # Bundled zero-egress vulnerable app + IaC + detection sink
└── tests/             # Unit, policy-bypass, checkpoint, oracle, and end-to-end --lab tests
```

---

## 10. Phased Implementation Roadmap

### Phase 1 — Core Engine, Safety, Checkpoints & Closed-Loop MVP (`--lab` Ready)
- Project scaffolding, typed Blackboard + SQLite store, and `ModelRouter` (cloud + Ollama/vLLM + Secret Scrubber).
- Fail-closed `roe.yaml` Policy Engine, **Human Decision Checkpoint Engine** (`CP-1`..`CP-6` pause/resume via CLI), Tool Gateway, Audit Ledger, AST Context Compactor, and Execution Monitor.
- Core agents (**Orchestrator**, **Security Engineer**, **Pen Test / Red Team**, **SWE**, **Test Engineer**, **Reviewer Engineer**) + **Exploit Oracle** and **Patch/Test Oracle**.
- Bundled `--lab` vulnerable target to prove end-to-end: *Discover -> Exploit Proof -> Patch -> Test & Review -> Re-Verify Blocked -> Human Gate*.

### Phase 2 — Full 10-Agent Roster, Quality Gates & Blue Team / Architecture Hardening
- Add **Security Systems Engineer** (STRIDE threat model, IaC/Checkov/OPA oracle, ADRs), **Blue Team Agent** (Sigma/Falco/Wazuh Detection-as-Code + Detection Replay Oracle), and **Quality Engineer** (lint/type/complexity/perf Quality Gate Oracle).
- Dual-Track Recon + Finding Reconciliation + Attack-Surface Graph + Filtering Docker Broker.
- Bidirectional MCP support + SARIF 2.1.0 + diff-scoped CI/CD GitHub Action.

### Phase 3 — Continuous Active Defense & Production Service
- Event-driven daemon (FastAPI + Postgres/pgvector + resumable workflows) triggered by Git webhooks, CVE/SBOM feeds, and SIEM alerts.
- Multi-channel HITL Approval Queue (Web UI + Slack/GitHub webhooks) and vendor-neutral SIEM/EDR adapters (Elastic, Wazuh, GitHub, Jira).
- Local/hosted observability dashboard (attack-surface graph, defense coverage matrix, quality/review velocity, and model cost analytics).
