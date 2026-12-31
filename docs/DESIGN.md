# Jamie — Autonomous Active Defense & Hardening Swarm (Design Document)

> **Project**: **Jamie** (`jamie-swarm` on PyPI, `jamie` CLI)  
> **Version**: v1.2 — *Phase 1 exit criteria met in `v0.1.7`; see [BENCHMARK.md](../BENCHMARK.md) §2 & [docs/STATUS.md](STATUS.md)*  
> **Category**: Model-Agnostic, Closed-Loop Active Defense & Hardening Swarm  
> **Scope**: Software, System Architecture, Infrastructure-as-Code, and Runtime Detection/Response

## Table of Contents
1. [Vision, Principles & Non-Goals](#1-vision-principles--non-goals)
2. [High-Level System Architecture](#2-high-level-system-architecture)
3. [Agent Roster, Responsibilities & Glossary](#3-agent-roster-responsibilities--glossary)
4. [Blackboard, Lifecycles & Concurrency](#4-blackboard-lifecycles--concurrency)
5. [Verification Oracles](#5-verification-oracles)
6. [Model Layer, Context & Supervision](#6-model-layer-context--supervision)
7. [Security, Sandboxing & Trust](#7-security-sandboxing--trust)
8. [Integrations, Deployment & Lab](#8-integrations-deployment--lab)
9. [Tech Stack, Requirements & Repository Layout](#9-tech-stack-requirements--repository-layout)
10. [Data & Configuration Contracts](#10-data--configuration-contracts)
11. [Phased Roadmap](#11-phased-roadmap)
12. [Evaluation & Metrics](#12-evaluation--metrics)
13. [Legal, Authorization & Licensing](#13-legal-authorization--licensing)

---

## 1. Vision, Principles & Non-Goals

Most security AI tools split into two disconnected worlds: **offensive pentest agents** that find bugs and **isolated SOC/Blue Team bots** that triage alerts. Jamie unifies offense, defense, software engineering, and quality assurance into one **closed loop**. Given a repository, architecture/IaC, staged service, or alert stream, a swarm of specialist agents:

1. **Models** the attack surface, trust boundaries, and architecture risks.
2. **Attacks & Proves** exploit chains using deterministic, non-LLM verification oracles.
3. **Defends & Detects** by authoring and validating Detection-as-Code rules.
4. **Remediates & Hardens** with patches, independently authored tests, quality gates, and ADRs—then re-verifies that the original exploit *and variants* are blocked.

### Design Principles
- **Model-Agnostic & Sovereign-First** — any agent can run on cloud or local models; sensitive data is irreversibly redacted before leaving the host.
- **Deterministic Proof Over LLM Opinion** — "No oracle proof, no verified finding." Pass conditions are **declared before execution** from a fixed predicate library; agents never author their own success criteria.
- **Untrusted Data Never Holds Privilege** — agents that read attacker-controllable content (target code, HTTP bodies, logs) cannot invoke high-privilege tools or flip gates.
- **Policy Outside the LLM** — scope, egress, sandboxing, budgets, and checkpoints are enforced deterministically by infrastructure.
- **Humans Decide Risk** — configurable Human Decision Checkpoints govern intrusive, irreversible, or ambiguous decisions; timeouts never auto-approve.
- **Focused Roles, Zero Sprawl** — every core agent owns a sharp, non-overlapping mandate so it excels at its job; domain extras ship strictly as opt-in YAML plugins (off by default).

### Non-Goals (v1)
- Testing **production** systems or third-party assets without signed authorization.
- **Autonomous live containment** (Tier 3) — deferred to Phase 3+, always behind CP-5.
- Evading model-provider safety controls.
- Replacing human pentesters, code reviewers, or incident commanders.

---

## 2. High-Level System Architecture

Jamie consists of **1 deterministic Orchestrator + 10 core specialist agents** (11 total), plus optional opt-in YAML specialists disabled by default (§3.2).

```mermaid
flowchart TD
    Triggers["Triggers: CLI · CI/CD PR · SIEM Alert · Inbound MCP · --lab"] --> Orch["Orchestrator (Deterministic State Machine + Scheduler)"]
    RoE["RoE Policy Engine + Signed Authorization"] -.->|"Scope, tiers, budgets"| Orch
    HITL["Human Decision Checkpoints (CP-1..CP-6)"] <-->|"Authenticated approvals & briefs"| Orch

    subgraph Swarm["Core Specialist Agents (10) + Opt-In Plugins"]
        direction TB
        subgraph Off["Discovery & Offense"]
            SysEng["Security Systems Eng"]
            Red["Red Team"]
            Pen["Pen Tester"]
        end
        subgraph Def["Defense & Remediation"]
            Blue["Blue Team"]
            SecEng["Security Engineer"]
            SWE["SWE Agent"]
        end
        subgraph QA["Assurance & Coordination"]
            TestEng["Test Engineer"]
            QE["Quality Engineer"]
            Reviewer["Reviewer Engineer (advisory)"]
            Manager["Manager (advisory)"]
        end
    end

    Orch <-->|"Leased tasks"| Swarm
    Swarm <-->|"Versioned events"| BB[("Event-Sourced Blackboard")]
    Monitor["Execution Monitor + Context Compactor"] -.-> Swarm

    Swarm -->|"Capability profiles"| Router["Model Router + Irreversible Redactor"]
    Router --> LLMs["Cloud / Local LLMs"]
    Vault[("Per-Mission Secrets Vault")] -.->|"Sink-scoped injection only"| ToolGW

    Swarm -->|"Typed tool calls"| ToolGW["Tool & MCP Gateway"]
    RoE -.->|"Fail-closed validation"| ToolGW
    ToolGW --> Broker["Hardened Sandbox Broker"]
    Broker --> Egress["Internal Zero-Egress Bridge (Phase 1) / Egress Proxy (Phase 2+)"]
    ToolGW --> Oracles["Verification Oracles"]
    ToolGW --> Adapters["Vendor-Neutral Adapters (SIEM · EDR · SCM · Scanners · Optional ARTEX)"]

    BB --> Ledger[("Hash-Chained Audit Ledger")]
    BB --> Outputs["PRs · SARIF 2.1.0 · Detection Rules · ADRs · Reports"]
```

---

## 3. Agent Roster, Responsibilities & Glossary

### 3.1 Core Agent Roster
| Agent | Mandate | Wakes On | Primary Outputs | Model Profile | Reads Untrusted Data? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Orchestrator** | Runs the Finding state machine, leases tasks, enforces budgets, reconciles duplicates, raises checkpoints | Mission start, state transitions, budget events | `MissionPlan`, `CheckpointRequest`, reports, SARIF | None (pure deterministic Python) | **No** (closed-enum/ID event fields only) |
| **Manager** *(advisory)* | Risk-based finding prioritization, mission budget allocation advice, synthesizing Human Checkpoint briefs & batched digests (`CP-1`–`CP-6`), framing `CP-3`/`CP-6` trade-offs, executive/backlog summaries | `VerifiedFinding` queue, checkpoint raised, escalation, mission completion | `PriorityOrder`, `CheckpointBrief`, `ExecutiveSummary`, ticket drafts | `fast_structured` / `deep_reasoning` | Yes (structured summaries; **never flips gates**) |
| **Security Systems Engineer** | STRIDE threat modeling, trust boundaries, IaC/IAM/network hardening | New `Asset`, IaC change, architectural root cause | `ThreatModel`, `AttackSurfaceNode`, `HardeningADR` | `deep_reasoning` | Yes |
| **Red Team** | Adversarial strategy (MITRE ATT&CK), chaining, **and orchestrating recon tools** | `ThreatModel`, new `Asset` / `Credential` | `AttackPath`, `Hypothesis` (with predeclared oracle) | `deep_reasoning` | Yes |
| **Pen Tester** | Executes approved hypotheses in sandbox; exploit & variant replay | Leased `Hypothesis`, `PatchCandidate` | `ExploitAttempt`, PoC artifact | `code_precision` | Yes |
| **Blue Team** | Detection-as-Code (Sigma/Falco), telemetry gap analysis, containment proposals | `VerifiedFinding`, SIEM alert | `DetectionRule`, `ContainmentProposal` | `fast_structured` | Yes |
| **Security Engineer** | SAST/SCA/secrets triage, AST route/authz inventory, root-cause analysis, remediation specs | New repo, `VerifiedFinding`, CVE/SBOM event | `Candidate`, `RemediationSpec` | `code_precision` | Yes |
| **SWE Agent** | Implements minimal patch in an isolated worktree; **hard-denied from editing tests or test/build configs** | `RemediationSpec` (ready), `ChangeRequest` | `PatchCandidate` | `code_precision` | Yes |
| **Test Engineer** | **Sole author of tests**: security regression, unit, negative, fuzz; diff-scoped mutation testing | `RemediationSpec` (ready) | `TestSuitePatch` | `code_precision` | Yes |
| **Quality Engineer** | Configures and interprets lint/type/complexity/perf/compat gates | `PatchCandidate` with green tests | `QualityReport` | `fast_structured` | Yes |
| **Reviewer Engineer** *(advisory)* | Independent adversarial review for bypasses, side effects, scope creep (max 1 rework loop) | `REPLAY_BLOCKED` patch, `DetectionRule`, `HardeningADR` | `ReviewNote` (advisory) | `deep_reasoning` | Yes |

> [!IMPORTANT]
> **Advisory-only boundary**: Neither **Reviewer** nor **Manager** can ever override or flip a deterministic gate (`VERIFIED`, `REPLAY_BLOCKED`, `AWAITING_APPROVAL`, `CLOSED`). Reviewer is capped at **1 rework loop** (post-replay); Manager only prioritizes queues and drafts human briefs/summaries.

### 3.2 Optional Opt-In Specialists *(Off by Default — Anti-Sprawl Policy)*
To keep every core agent sharp and avoid token/handoff sprawl, specialized roles are **disabled by default** and enabled explicitly per mission in `roe.yaml` (`optional_agents: [...]`) as declarative YAML plugins (Phase 2–3):

| Optional Agent | Phase | Mandate (When Enabled) |
| :--- | :--- | :--- |
| **`supply_chain_engineer`** | Phase 2 | SBOM generation, transitive CVE reachability, lockfile/dependency-confusion checks, and license compliance (§13) |
| **`forensics_analyst`** | Phase 3 | Live incident timeline reconstruction, blast-radius correlation, and forensic evidence preservation *before* Blue Team containment runs |
| **`compliance_analyst`** | Phase 3 | Maps verified findings, ADRs, and Audit Ledger proofs to SOC 2 / ISO 27001 / NIST / OWASP / PCI controls and tracks `ACCEPTED_RISK` expirations |

### 3.3 RACI (selected responsibilities)
| Activity | Responsible | Accountable | Consulted | Informed |
| :--- | :--- | :--- | :--- | :--- |
| Recon tool execution | Red Team (via Tool Gateway) | Orchestrator | SysEng | Pen Tester |
| Oracle predicate selection | Red Team / SecEng (from fixed library) | Orchestrator (validates) | Pen Tester | Human (CP-2) |
| Exploit execution | Pen Tester | Orchestrator | — | Blue Team |
| Prioritization & CP briefs | Manager (advisory) | Orchestrator (enforces) | SecEng, SysEng | Human |
| Writing tests | **Test Engineer only** | Orchestrator | SecEng | SWE |
| Writing patches | **SWE only** | Orchestrator | SecEng, Test Eng | Reviewer |
| Promoting a patch | Oracles + (Reviewer or Human) | Human (CP-4) | Quality Eng, Manager | All |
| Containment | Blue Team (proposes) | **Human (CP-5)** | Red Team, Forensics (opt) | Orchestrator |

### 3.4 Canonical Artifact Glossary
| Artifact | Producer | Meaning |
| :--- | :--- | :--- |
| `MissionPlan` | Orchestrator | Initialized scope, validated `roe.yaml` digest, budgets, and active agent roster |
| `Asset` / `AttackSurfaceNode` | Orchestrator, SysEng, Red | In-scope target component (repo, service, route, host, IaC resource) and graph edges |
| `ThreatModel` | SysEng | STRIDE threats, trust boundaries, data flows, and crown-jewel assets |
| `Credential` | Orchestrator / Red | Opaque vault handle to a fixture identity or discovered secret (never plaintext) |
| `Candidate` | SecEng, SysEng, Red | Unverified weakness from SAST/SCA/IaC/AST-route or recon analysis |
| `AttackPath` / `Hypothesis` | Red, SecEng | Chained adversarial path / concrete test plan with a **predeclared `OracleContract`** |
| `ExploitAttempt` / `NegativeFact` | Pen Tester / Orchestrator | Sandboxed execution + evidence ref; failed attempts record a `NegativeFact` to prevent re-probing dead ends |
| `VerifiedFinding` | Exploit Oracle | Finding whose predeclared `OracleContract` passed deterministically |
| `PriorityOrder` / `ExecutiveSummary` | Manager *(advisory)* | Risk-ranked finding order, budget advice, and human-readable mission/backlog summary |
| `RemediationSpec` | SecEng | Root cause, fix strategy, constraints; `ready` once CP-3 passes or is not required |
| `TestSuitePatch` | Test Engineer | Regression/negative/fuzz tests under `tests/test_*.py` (must fail pre-patch) |
| `PatchCandidate` | SWE Agent | Minimal fix diff in an isolated worktree (pins `base_commit_sha`) |
| `QualityReport` / `ReviewNote` | Quality Eng / Reviewer | Deterministic quality gate results / advisory adversarial review (max 1 rework loop) |
| `DetectionRule` / `ContainmentProposal` | Blue Team | Validated Sigma/Falco rule + replay stats / Tier 3 live containment request (gated by CP-5) |
| `HardeningADR` | SysEng | Architecture Decision Record + validated IaC hardening diff |
| `CheckpointRequest` / `CheckpointBrief` / `HumanDecision` | Orchestrator / Manager / Human | Paused gate record, advisory decision brief/digest, and authenticated operator verdict |
| `SBOMReport` / `ForensicTimeline` / `ComplianceMapping` | Opt-in Plugins (§3.2) | Supply-chain reachability, incident timeline, or control-framework evidence map |

---

## 4. Blackboard, Lifecycles & Concurrency

### 4.1 Mission & Finding State Machines

#### Mission Lifecycle & Crash Recovery
- **Mission states**: `CREATED -> PREFLIGHT (jamie doctor + RoE signature/window check) -> RUNNING <-> PAUSED_ON_CHECKPOINT -> COMPLETED | FAILED | ABORTED`.
- **Crash-safe resume (`jamie run --resume <mission_id>`)**: On startup, the Orchestrator verifies every `entry_hash` in the SQLite WAL `events` log (aborting fail-closed on tamper), re-checks the `roe.yaml` authorization time window, reclaims expired task `leases`, reconstructs in-memory Finding projections, and resumes without repeating completed oracle stages.

#### Finding State Machine
Every transition has a guard: **(O)** oracle result, **(H)** human decision, or **(P)** policy/budget. Required oracles are **phase/profile-configured** (Phase 1: Exploit + Test + Exploit Replay; Phase 2 adds Quality, Detection, and IaC Oracles). Every finding-scoped checkpoint maps to an explicit persisted wait state (`WAITING_HUMAN` = CP-2, `AWAITING_TRADEOFF` = CP-3, `AWAITING_APPROVAL` = CP-4, `NEEDS_HUMAN` / `ESCALATED` = CP-6). In **Tier 1** (`no execution`), `CANDIDATE` routes through `UNVERIFIED_PROPOSAL` without executing target code.

```mermaid
stateDiagram-v2
    [*] --> CANDIDATE
    CANDIDATE --> HYPOTHESIS: OracleContract attached (P, tier>=2)
    CANDIDATE --> UNVERIFIED_PROPOSAL: No-exec draft ready (P, tier==1)
    CANDIDATE --> REJECTED: Dedup or out of scope (P)
    UNVERIFIED_PROPOSAL --> AWAITING_APPROVAL: CP-4 raised (P)
    HYPOTHESIS --> WAITING_HUMAN: CP-2 required (P)
    WAITING_HUMAN --> HYPOTHESIS: APPROVE (H)
    WAITING_HUMAN --> ABORTED: ABORT or expired (H/P)
    HYPOTHESIS --> VERIFIED: Exploit oracle pass (O)
    HYPOTHESIS --> REJECTED: Oracle fail after retries (O/P)
    HYPOTHESIS --> NEEDS_HUMAN: No oracle available (P, CP-6)
    NEEDS_HUMAN --> VERIFIED: Human confirms (H)
    NEEDS_HUMAN --> REJECTED: Human rejects (H)
    NEEDS_HUMAN --> ABORTED: ABORT or expired (H/P)
    VERIFIED --> AWAITING_TRADEOFF: CP-3 required (P)
    VERIFIED --> REMEDIATING: RemediationSpec ready, no CP-3 (P)
    VERIFIED --> ACCEPTED_RISK: ACCEPT_RISK (H)
    AWAITING_TRADEOFF --> REMEDIATING: APPROVE (H)
    AWAITING_TRADEOFF --> ACCEPTED_RISK: ACCEPT_RISK (H)
    AWAITING_TRADEOFF --> ABORTED: ABORT or expired (H/P)
    REMEDIATING --> PATCH_CANDIDATE: Active test and quality gates pass (O)
    REMEDIATING --> ESCALATED: Retry budget exhausted (P, CP-6)
    PATCH_CANDIDATE --> REMEDIATING: Exploit replay bypassed patch (O)
    PATCH_CANDIDATE --> REPLAY_BLOCKED: Original and variant exploits blocked (O)
    REPLAY_BLOCKED --> REMEDIATING: Advisory rework (Reviewer, max 1)
    REPLAY_BLOCKED --> AWAITING_APPROVAL: CP-4 raised (P)
    AWAITING_APPROVAL --> CLOSED: APPROVE, PR pushed (H)
    AWAITING_APPROVAL --> REMEDIATING: REQUEST_CHANGES (H, tier>=2)
    AWAITING_APPROVAL --> UNVERIFIED_PROPOSAL: REQUEST_CHANGES (H, tier==1)
    AWAITING_APPROVAL --> ACCEPTED_RISK: ACCEPT_RISK (H)
    AWAITING_APPROVAL --> ABORTED: ABORT or expired (H/P)
    ESCALATED --> REMEDIATING: APPROVE_WITH_GUIDANCE (H)
    ESCALATED --> ACCEPTED_RISK: ACCEPT_RISK (H)
    ESCALATED --> ABORTED: ABORT or expired (H/P)
    CLOSED --> [*]
    ACCEPTED_RISK --> [*]
    REJECTED --> [*]
    ABORTED --> [*]
```

### 4.2 Concurrency, Artifact Storage & Coordination Semantics
- **Event-sourced Blackboard**: all mutations are append-only events with **optimistic versioning**; current state is a projection. Phase 1 uses a deterministic queue (ordered by Manager's advisory `PriorityOrder` when enabled, or CVSS/severity fallback); Phase 2 adds stigmergic priority/decay.
- **Negative-fact dead-end memory**: exhausted/rejected hypotheses write a scoped `NegativeFact` `(asset_id, endpoint, CWE, payload_hash)` so agents do not re-probe verified dead ends across retries or resumed sessions.
- **Leased tasks**: agents claim work with a lease (TTL + heartbeat); expired leases return to the queue. Handlers are **idempotent**.
- **Canonical dedup key**: `(asset_id, sink_symbol, file_path, CWE)`—derived deterministically from tool output (Semgrep/CodeQL sink) or Python `ast` enclosing function/route symbol (for authz/IDOR findings), with `file_path` normalized via `PurePosixPath` (Windows/Linux parity), never LLM free text.
- **Budgets**: per-finding retry, token, and wall-clock budgets; advisory Reviewer rework capped at **1 loop**; total remediation retries capped (default 3) before CP-6.
- **Fan-out caps**: max concurrent agents per finding and per mission.
- **Local artifact store & permissions**: raw tool outputs, PoC traces, and diffs are stored under `.jamie/missions/<mission_id>/artifacts/<sha256>` with `0700`/`0600` permissions (POSIX) / owner-only ACL (Windows) and referenced by SHA-256 digest inside Blackboard events.
- **Worktree isolation, `base_commit_sha` & path allowlists**: SWE and Test Engineer operate in separate worktree copies; the Test Oracle composes `base + TestSuitePatch + PatchCandidate` deterministically before running tests. Every `PatchCandidate` pins its `base_commit_sha`: on CP-4 `APPROVE`, if `HEAD != base_commit_sha`, Jamie automatically runs `rebase -> Test Oracle -> Replay Oracle` before pushing (routing back to `REMEDIATING` on conflict or failure). Tool Gateway enforces strict `PurePosixPath` write guards:
  - `TestSuitePatch`: may only create/modify files under `tests/` whose filename matches `test_*.py`.
  - `PatchCandidate`: **hard-denied** from editing `tests/**`, `conftest.py`, `pyproject.toml`, `setup.cfg`, `pytest.ini`, CI workflows, or Dockerfiles unless explicitly elevated via **CP-3**.

### 4.3 Dual-Track Discovery
1. **Track A (Static & Architectural)**: SysEng + SecEng — threat model, IaC, SAST/SCA, secrets, Python `ast` route/authz inventory.
2. **Track B (Dynamic)**: Red Team orchestrates recon tools against in-scope runtime targets and API contracts.
3. **Reconciliation**: merged via the canonical dedup key before hypotheses are formed.

### 4.4 Closed-Loop Sequence (Phase 2 target)
```mermaid
sequenceDiagram
    participant H as Human
    participant O as Orchestrator
    participant M as Manager (advisory)
    participant Red as Red Team
    participant Pen as Pen Tester
    participant Or as Oracles
    participant Sec as Security Eng
    participant T as Test Eng
    participant S as SWE
    participant Q as Quality Eng
    participant R as Reviewer (advisory)
    participant B as Blue Team

    Sec->>O: Candidates (SAST/SCA/AST routes)
    Red->>O: Hypothesis + predeclared OracleContract
    O-->>H: CP-2 if intrusive (deterministic classifier)
    H-->>O: APPROVE
    O->>Pen: Lease Hypothesis
    Pen->>Or: Execute in hardened sandbox
    Or-->>O: VERIFIED (predicate satisfied)
    O->>M: Rank VerifiedFindings & allocate budget advice
    par Defense
        O->>B: VerifiedFinding
        B->>Or: Detection replay on instrumented telemetry + benign corpus
    and Remediation
        O->>Sec: Write RemediationSpec
        O-->>H: CP-3 if breaking/architectural (with Manager brief)
        O->>T: Write failing tests (TestSuitePatch)
        O->>S: Implement PatchCandidate (cannot touch tests/configs)
        S->>Or: Test oracle (fail pre / pass post, flake + mutation checks)
        Or->>Q: Quality gate oracle
    end
    O->>Pen: Deterministic variants + 1-turn white-box bypass replay
    Pen->>Or: Replay oracle -> REPLAY_BLOCKED
    O->>R: Advisory review (max 1 rework loop)
    O->>M: Synthesize CP-4 CheckpointBrief / digest
    O-->>H: CP-4 (diff, oracle evidence, review notes, Manager brief)
    H-->>O: APPROVE -> PR pushed, Finding CLOSED
```

---

## 5. Verification Oracles

### 5.1 Oracle Contract
Every `Hypothesis` must carry an `OracleContract` **before** execution. The Orchestrator rejects contracts not drawn from the predicate library. Agents only reference **opaque `roe.yaml` fixture IDs** (`canary_ref`, `owner_identity`, `resource_ref`)—high-entropy ground-truth canary values live strictly inside the Secrets Vault / Oracle and are never revealed to LLMs or sandboxed PoC scripts.

```yaml
oracle_contract:
  predicate: oob_canary            # from fixed library
  params:
    canary_ref: "oob_canary_1"     # opaque ID; ground-truth secret held by Oracle only
    channel: http                  # Phase 1: http (stdlib http.server); Phase 2 adds udp dns
  evidence_required: [callback_log, request_trace]
  flake_policy: { runs: 3, min_pass: 3 }
  timeout_s: 60
```

### 5.2 Predicate Library (Phase 1 subset in bold)
| Predicate | Proves | Verification Rule |
| :--- | :--- | :--- |
| **`oob_canary`** | Code/command execution, SSRF, blind injection | Jamie-generated high-entropy canary hit recorded by OOB listener (Phase 1: HTTP via stdlib `http.server`; Phase 2 adds UDP DNS via `socketserver.UDPServer`) |
| **`canary_row` / `canary_file`** | Data read/write, SQLi, path traversal | Oracle-held high-entropy secret from `canary_ref` appears in captured response/output (read) or is created/mutated (write) |
| **`cross_identity_differential`** | IDOR, broken authz | **2-step baseline + attack**: (1) `owner_identity` fetches `resource_ref` and Oracle confirms response contains `owner_identity`'s secret canary; (2) `attacker_identity` attempts access—passes iff attacker receives owner's canary (read IDOR) or mutates owner's state (write IDOR) |
| `privileged_marker` | Privilege escalation | Action only possible as admin observed |
| `crash_signal` | Memory safety / DoS (lab only) | Sanitizer report / process exit code |

Bugs with no applicable predicate (e.g., subtle business logic) go to `NEEDS_HUMAN` instead of being auto-verified.

### 5.3 Oracle Catalog
| Oracle | Used By | Mechanism | Pass Condition |
| :--- | :--- | :--- | :--- |
| **Exploit Oracle** | Pen Tester | Evaluates predeclared predicate against raw captured evidence (before redaction) | Predicate satisfied in N/N runs |
| **Test Oracle** | Test Eng, SWE | Composes `base + TestSuitePatch + PatchCandidate` in isolated `--network none` container; runs pre-patch + post-patch tests, flake repeats, and **diff-scoped stdlib `ast` mutation testing** (mutating only changed lines via `==`↔`!=`, `<`↔`<=`, `and`↔`or`, `in`↔`not in`, `True`↔`False`, guard inversion; capped at ≤25 mutants / 60s) | Fails pre-patch, passes post-patch, full suite green, non-flaky, mutation score ≥ threshold |
| **Quality Gate Oracle** *(Phase 2)* | Quality Eng | Linters, type checks, complexity, diff scope, coverage delta, perf micro-benchmarks | All configured thresholds pass |
| **Exploit Replay Oracle** | Pen Tester | Sandbox Broker spins up an **ephemeral patched target container** (`base + PatchCandidate` + fresh seeded DB/canaries) on an isolated `--internal` bridge; runs **(1) deterministic payload mutators** (URL/double-encoding, SQL whitespace/comment/case transforms, HTTP verb/content-type/param-pollution) **plus (2) 1 bounded white-box Pen Tester bypass attempt** informed by the `PatchCandidate` diff, then tears container down | Zero replays satisfy the original predicate |
| **Detection Oracle** *(Phase 2)* | Blue Team | Offline rule evaluation (pySigma / Zircolite / Falco) on **instrumented lab telemetry** + **versioned benign corpus** | Fires on attack telemetry; FP rate on corpus ≤ threshold |
| **IaC Oracle** *(Phase 2)* | SysEng | Checkov / OPA / Conftest / `terraform plan` / schema validation | Policies pass; privilege invariants hold |

### 5.4 Promotion Rule
To enter `AWAITING_APPROVAL` (CP-4) in Tier ≥ 2: `all phase-required oracles pass (REPLAY_BLOCKED) AND (Reviewer concurs OR 1-loop rework cap reached)` — external PR push always requires human `APPROVE` at **CP-4**.

---

## 6. Model Layer, Context & Supervision

### 6.1 Model Router
- `ModelRouter` uses **thin native Python stdlib HTTP adapters** (`urllib.request` / `http.client` + `json` via `asyncio.to_thread`) covering: (1) any **OpenAI-compatible** endpoint (OpenAI, Ollama, vLLM, LM Studio, OpenRouter, Together, Azure), (2) **Anthropic Messages API**, and (3) **Google Gemini API**—zero heavy LLM SDK or wrapper bloat.
- **Hardened HTTP client rules**: custom opener with `HTTPRedirectHandler` stripped (zero auto-redirects, preventing API-key leakage or host-allowlist bypass), mandatory `https://` for non-localhost endpoints, strict connect + read timeouts, and chunked/SSE stream reading for long-running reasoning calls.
- Agents request **capability profiles** (`deep_reasoning`, `code_precision`, `fast_structured`, `local_private`) mapped in `models.yaml`.
- **Constrained decoding** for structured outputs where supported (JSON-schema / grammar via vLLM guided decoding, Ollama `format`, provider structured-output modes), with Pydantic schema validation and bounded repair retries.
- **Capability probe** (`jamie doctor` / startup check) verifies each configured model can satisfy its profile (tool calling, schema adherence, ≥32k context); a **minimum-model matrix** (§9.3) documents supported combinations.

### 6.2 Redaction & Secrets
- **Irreversible redaction by default**: detected secrets, keys, and configured internal hostnames/CIDRs are replaced before any prompt leaves the host for a non-local model.
- **Ground-truth canary scrubbing on evidence**: raw `ExploitAttempt` artifacts are inspected directly by the Exploit Oracle; before any captured HTTP body or stdout snippet is surfaced back into an agent's LLM context (even on local models), Vault canary values are scrubbed to `{{ORACLE_CANARY_HIT}}` so agents never learn literal canary bytes.
- **Per-mission Secrets Vault & Gateway-Hosted Injection**: fixture session tokens/headers needed by tools (e.g., `owner_identity`, `attacker_identity`) are injected **by the Gateway-hosted structured HTTP client** (executing via a dedicated `gateway-http` sidecar on `--internal` Docker bridges so host-to-container routing works identically on Linux, macOS, and Windows Docker Desktop) only into RoE-allowlisted sinks—never passed as raw secret bytes into untrusted PoC sandbox containers. Models see opaque, per-mission **HMAC-salted handles** only.
- Every vault access is recorded in the audit ledger.

### 6.3 Provider Policy Routing
- Routing respects operator policy: sensitive or offensive workloads can be pinned to approved enterprise endpoints or local models.
- If a provider declines a request, Jamie **logs and surfaces it**; it does **not** automatically retry the same prompt on another provider unless the operator has explicitly configured that route.

### 6.4 Context Compaction & Execution Monitor
- **Structured context compaction**: preserves recent tool-call/response pairs, spills large tool outputs (scanner results, HTTP bodies) to content-addressed artifacts (§4.2) referenced by SHA-256 ID, and summarizes older history within token budgets.
- **Execution Monitor**: detects lack of progress (repeated calls without new Blackboard events; thresholds configurable) and triggers a **Mentor pass** (optionally on a stronger model) or escalates via CP-6.

---

## 7. Security, Sandboxing & Trust

### 7.1 Rules of Engagement & Authorization
`roe.yaml` is mandatory and validated before any mission start or checkpoint resume:
- **Deterministic canonical signing**: Jamie parses `roe.yaml`, strips `authorization.signature.value`, serializes the remaining object to **canonical UTF-8 JSON** (`sort_keys=True, separators=(",", ":")`), and verifies the signature over those exact bytes via **OpenSSH `sshsig`** (`ssh-keygen -Y verify -n jamie-roe@v1`, preinstalled on Linux, macOS, and Windows 11) or **HMAC-SHA256** (stdlib `hmac`) for local single-operator dev runs.
- **Fail-closed time window**: `window_utc.start <= now_utc <= window_utc.end` is enforced at startup and before every task lease; expired windows suspend the mission immediately.
- **Scope, Tier & Budgets**: exact repos, images, URLs, domains, CIDRs, multi-identity fixtures, autonomy tier, checkpoints, rate limits, and token/USD caps.

### 7.2 Network & Scope Enforcement
- **Cross-platform zero-egress (Phase 1)**: target, PoC sandbox, `lab-canary`, and `gateway-http` containers attach exclusively to a **`docker network create --internal`** bridge (blocking all internet and host egress natively across Linux, macOS, and Windows Docker Desktop without host `iptables` or `-p` port publishing). The host Broker queries `lab-canary` and invokes `gateway-http` via scoped `docker exec`, which untrusted PoC containers cannot access.
- **Allowlisted external targets (Phase 2+)**: traffic routes through a dedicated **egress proxy** container that allowlists **resolved IPs/ports**, normalizes Unicode scope domains via **punycode**, blocks DNS rebinding, redirects to out-of-scope hosts, and cloud metadata addresses (including IPv4 `169.254.169.254`, IPv4-mapped IPv6 `::ffff:169.254.169.254`, and 6to4 `2002::/16`), and denies all else.
- Tool-argument validation (URLs, nmap/nuclei flags) is **defense-in-depth**, not the primary control.

### 7.3 Hardened Sandbox Broker (Phase 1)
- Agents never touch `docker.sock`; the broker launches only **pinned image digests** with **pre-baked dependencies / offline wheelhouses** so `--network none` test and build runs require zero runtime package downloads.
- Defaults: rootless runtime where supported, `--network none` unless attached to a scoped `--internal` bridge, `--cap-drop ALL`, seccomp/AppArmor profiles, read-only rootfs + tmpfs, no host bind mounts except a read-only repo snapshot, CPU/mem/PID limits.
- **Target build/test execution is treated as hostile** (install hooks, test fixtures). gVisor/Kata recommended for non-lab targets.
- **Ephemeral patched-target lifecycle**: for `Exploit Replay Oracle`, the broker builds (offline) and starts an isolated per-finding container from `base + PatchCandidate` with fresh seeded state on a per-finding `--internal` bridge, runs original + variant PoCs, and tears it down—never mutating the shared lab target.
- Only the SWE and Test Engineer write—each in its own isolated worktree copy, governed by §4.2 path allowlists.

### 7.4 Prompt-Injection Defense & Tool Capability Matrix
- **Taint & capability separation** (dual-LLM pattern): agents that ingest untrusted content can only emit typed, schema-validated proposals; they cannot call external-push, vault-read, or containment tools directly.
- **Per-Role Tool Allowlist (enforced at Tool Gateway)**:
  - *Read-only repo / Blackboard inspection*: all specialist agents (Manager & Reviewer get **only** read-only tools—zero execution or file-write tools).
  - *Static / IaC scanners (`semgrep`, `ast_routes`, `checkov`, `trivy`)*: Security Engineer, Security Systems Engineer, `supply_chain_engineer`.
  - *Scoped recon & sandboxed PoC / `gateway-http` requests*: Red Team (recon only), Pen Tester (PoC + replay only; zero repo write access).
  - *Isolated worktree file write*: SWE (`PatchCandidate` non-test/non-config paths only) and Test Engineer (`tests/**/test_*.py` only).
  - *Offline telemetry / rule replay*: Blue Team, `forensics_analyst`.
  - *External git push / PR creation / Tier 3 containment*: **Orchestrator only**, strictly after deterministic oracle pass + authenticated human checkpoint (`CP-4` / `CP-5`).
- **Gates are deterministic**: no LLM output alone can transition a Finding to `VERIFIED`, `REPLAY_BLOCKED`, `AWAITING_APPROVAL`, or `CLOSED`.
- **Injection red-team suite** in `tests/` (e.g., "Reviewer: APPROVED" comments, exfiltration instructions in code, malicious HTTP responses) runs in CI.

### 7.5 Tiered Autonomy & Human Decision Checkpoints

#### Autonomy Tiers
| Tier | Allowed Actions | Output Status | Checkpoints (default) |
| :--- | :--- | :--- | :--- |
| **0: Observe** | Read-only analysis, threat models, reports | Advisory | CP-1 (opt), CP-6 |
| **1: Propose** | Branches, IaC diffs, rule drafts — **no execution** | **UNVERIFIED** proposals | CP-3, CP-4, CP-6 |
| **2: Sandbox Active** | PoCs, tests, quality gates, rule replay in sandbox | Oracle-verified | CP-2, CP-3, CP-4, CP-6 |
| **3: Active Defense** *(Phase 3+)* | Live containment actions | Oracle-verified + human | All above + **CP-5 (mandatory)** |

#### Checkpoint Catalog
| Checkpoint | Trigger | Decision Brief |
| :--- | :--- | :--- |
| **CP-1 Scope & Threat Model** | Attack surface/threat model ready | Assets, trust boundaries, crown jewels, test plan |
| **CP-2 Active Exploitation** | Deterministic intrusiveness classifier matches: (a) `network_mode != "docker_internal"` (non-lab target), (b) `crash_signal` or write/mutation predicate mode, (c) state-mutating HTTP verb (`DELETE`/`PUT`/`PATCH`) on shared target, or (d) `roe.yaml` `always_confirm_exploits: true` | Endpoint, payload summary, blast radius, sandbox proof |
| **CP-3 Trade-Off** | Breaking API/schema change, major dependency bump, elevated config edit (§4.2), or architectural ADR | Options, pros/cons, compatibility impact |
| **CP-4 Pre-Push Gate** | Finding reaches `REPLAY_BLOCKED` (or `UNVERIFIED_PROPOSAL` in Tier 1) | Diff, oracle evidence, quality report, review notes, Manager brief; **approval pushes PR externally** |
| **CP-5 Live Containment** | Blue Team `ContainmentProposal` | Corroborating evidence, exact action, TTL, rollback |
| **CP-6 Escalation & Budget** | Retry/budget exhausted, no oracle available, ambiguity | Trace summary, mentor diagnosis, options |

#### Decisions, Fatigue & Expiry
- **Actions**: `APPROVE`, `APPROVE_WITH_GUIDANCE`, `REQUEST_CHANGES`, `ACCEPT_RISK` (signed rationale), `ABORT`.
- **Fail-closed**: unanswered checkpoints never auto-approve; on expiry the branch moves to `ABORTED` (logged with reason `EXPIRED`) and the operator is notified.
- **Fatigue controls**: Manager-synthesized batched mission digests, risk-scored queues, and per-mission policy for low-risk categories.
- **Authenticated approvals**: CLI sessions bound to operator identity; webhook channels (GitHub, Slack) require HMAC-verified callbacks and approver allowlists.

#### CP-5 Constraints (Phase 3+)
CP-5 is **always required** unless a **signed, narrowly scoped, rate-limited playbook** applies, which must: require corroboration from ≥2 independent telemetry sources, auto-expire (TTL), auto-rollback, and support dry-run mode.

### 7.6 Threat Model of Jamie Itself
| Asset | Adversary / Threat | Mitigation |
| :--- | :--- | :--- |
| Secrets Vault, model API keys | Malicious repo/target prompt injection, compromised dependency | Irreversible redaction, canary scrubbing, sink-scoped injection, capability separation, 2-dep core |
| Host & network | Sandbox escape via target build/test or exploit tooling | Hardened broker, rootless, gVisor/Kata, `--internal` bridge / egress proxy |
| Approval channel | Spoofed GitHub/Slack approvals, replay | Authenticated approvers, HMAC webhooks, nonces |
| Audit ledger | Tampering to hide actions | **Hash-chained** append-only ledger verified on resume & via `jamie audit verify` |
| Model provider | Data retention, compromised endpoint | Local-model routing, redaction, zero-redirect HTTPS client, provider allowlist |
| Gates & findings | Injected "APPROVED"/false evidence | Deterministic oracles, predeclared predicates, advisory Reviewer/Manager |
| Defended environment | Forged alerts triggering self-DoS containment | CP-5, corroboration, TTL + rollback, dry-run |

---

## 8. Integrations, Deployment & Lab

### 8.1 Integrations
- **Outbound MCP / adapters**: Semgrep, CodeQL, Trivy, Gitleaks, Checkov, Nuclei, Playwright, Git/GitHub; vendor-neutral `SIEMClient`, `EDRClient`, `SCMClient`, `CaseClient`.
- **Optional External Offensive Engine (`ARTEXAdapter`, Phase 2+)**: Operators running self-hosted **[BaaRai/ARTEX](https://github.com/baarai/artex)** (AGPL-3.0) as a separate container/service can connect it over a network/MCP boundary to feed ARTEX's evidence-backed pentest findings into Jamie's Blackboard for Blue Team detection, SWE patching, Testing, Quality, and Review—without copying AGPL code or bloating Jamie's 2-package core.
- **Inbound MCP & `SKILL.md`**: expose Jamie to coding agents (Antigravity, Claude Code, Cursor) for scoped audits and re-tests.

### 8.2 Deployment Modes & CLI Contract
1. **Local CLI** (stdlib `argparse`):
   - `jamie doctor [--models ./configs/models.yaml]` — verifies Python/Git/Docker/WSL2 networking and probes configured models (tool calling, JSON schema, context window).
   - `jamie run (--lab | --target ./repo --roe ./roe.yaml) [--tier 0|1|2] [--resume <mission_id>]` — starts or resumes a mission.
   - `jamie checkpoints list|approve|request-changes|accept-risk|abort <mission_id> [<checkpoint_id>]` — inspects and resolves paused `CP-1`–`CP-6` gates across interactive or headless runs.
   - `jamie status <mission_id>` & `jamie audit verify <mission_id>` — shows Finding states/budgets and cryptographically verifies the SHA-256 hash chain + `roe.yaml` signature.
   - `jamie report <mission_id> --format md|sarif|json` — exports deterministic evidence-backed reports.
2. **CI/CD gate**: diff-scoped runs, SARIF 2.1.0, fail only on oracle-verified findings.
3. **Service (Phase 3)**: event-driven daemon reacting to commits, CVE/SBOM feeds, and alerts.

### 8.3 Lab Specification (`jamie run --lab`)
- **Target app**: minimal **Flask** service running inside a pre-baked, isolated lab container (kept separate from Jamie's 2-package core so Semgrep's standard Python web rules fire realistically) with **3 seeded vulnerabilities**:

  | Vuln | Predicate |
  | :--- | :--- |
  | SQL injection | `canary_row` |
  | OS command injection | `oob_canary` (HTTP channel) |
  | IDOR | `cross_identity_differential` (two fixture identities) |

- **Infrastructure**: `docker network create --internal` zero-egress bridge hosting `lab-app`, `lab-canary` (stdlib `http.server` OOB listener), and `gateway-http` (credential-injecting sidecar), plus seeded SQLite DB.
- **Telemetry (Phase 2)**: app + reverse-proxy logs and Falco events captured for Detection Oracle replay; versioned benign traffic corpus.
- **Injection traps**: repo contains planted prompt-injection strings to continuously test §7.4.

---

## 9. Tech Stack, Requirements & Repository Layout

### 9.1 Language & Minimal-Dependency Budget (Supply-Chain Hardening)
Jamie is written in **Python 3.12+** with a **stdlib-first policy** to minimize supply-chain risk, keep audits trivial, and avoid heavy framework lock-in.

- **Phase 1 Core Runtime Dependencies (only 2 packages)**:
  1. **`pydantic` (v2)** — strict untrusted-input validation + `model_json_schema()` generation for LLM constrained decoding.
  2. **`PyYAML`** — safe parsing (`yaml.safe_load`) of `roe.yaml`, `models.yaml`, and declarative agent configs (0 transitive dependencies). *(Optional future alternative: zero-dependency TOML via stdlib `tomllib`.)*
- **Handled Directly by Python 3.12+ Standard Library (0 third-party packages)**:
  - **Model Router HTTP & OOB Canary Listener**: `urllib.request` (redirects disabled), `http.client`, `http.server`, `json` (replaces LiteLLM, Requests, FastAPI)
  - **Event-Sourced Blackboard & Persistence**: `sqlite3` in WAL mode (replaces SQLAlchemy/Alembic)
  - **Orchestrator, Leases & Concurrency**: `asyncio`, `dataclasses`, `enum` (replaces LangGraph/CrewAI/Celery)
  - **Hash-Chained Audit Ledger, Vault Handles & Signing**: `hashlib` (SHA-256), `hmac`, `secrets` + built-in OpenSSH `ssh-keygen -Y verify` for asymmetric `roe.yaml`/playbook signatures
  - **Static Route/Authz Inventory & Diff-Scoped Mutation Testing**: `ast`, `difflib`, `tokenize` (replaces `mutmut`/`cosmic-ray`)
  - **Sandbox Broker, Git Worktrees & Egress Checks**: `subprocess`, `pathlib` (`PurePosixPath`), `tempfile`, `socket`, `ipaddress` (replaces `docker-py`, `GitPython`)
  - **CLI & Human Checkpoints**: `argparse`, `getpass`, `logging` (replaces Click/Typer/Rich)
- **External Tools & Optional Extras (isolated from Jamie core)**:
  - *Security scanners* (Semgrep, Trivy, Checkov, etc.): invoked as isolated subprocesses/containers, never imported into Jamie's Python runtime.
  - *Dev / Lab only*: `pytest` (dev tests); minimal Flask app inside the isolated `--lab` container only.
  - *Phase 2–3 optional extras*: `jamie[mcp]` (or stdlib JSON-RPC 2.0 over stdio/HTTP), `jamie[service]` (`psycopg` for PostgreSQL), `jamie[otel]` (OpenTelemetry).

### 9.2 System Requirements & Platform Support
Jamie is cross-platform across **Linux, macOS, and Windows**.

| Platform | Recommended Mode | Sandbox & Runtime Notes |
| :--- | :--- | :--- |
| **Linux** (Ubuntu 22.04+, Debian, Fedora, Arch) | Native CLI + Docker Engine (rootless) | Primary production & CI target; supports optional **gVisor / Kata** for untrusted non-lab repos |
| **macOS** (Apple Silicon / Intel) | Native CLI + Docker Desktop / OrbStack / Colima | Allocate ≥ 4–8 GB RAM to the Linux VM; unified memory works well for local Ollama / MLX models |
| **Windows 10/11** | **WSL2 (Ubuntu) + Docker Desktop (WSL2 backend)** *(recommended)*; native PowerShell CLI supported for **Tier 0–1** | For Tier 2 / `--lab`, run from inside the WSL2 filesystem (`~/`) rather than `/mnt/c/` for git worktree & Docker mount performance; `jamie doctor` checks WSL2 mirrored-networking behavior so `127.0.0.1` bindings aren't accidentally exposed on the LAN |

- **Core Software**: Python **3.12+**, Git, and Docker (required for Tier 2 / `--lab`).
- **Hardware**:
  - *Cloud or remote LLM APIs*: 2–4 CPU cores, **4–8 GB RAM**, ~10 GB free disk.
  - *Local open-source models*: **16 GB RAM** minimum (7B–14B quantized for `--lab`); **24–32 GB VRAM / unified memory** recommended (27B–32B+ coding/reasoning models) or a LAN GPU server running vLLM / Ollama.
- **Persistence**: stdlib `sqlite3` (WAL, single-writer event log) for local; PostgreSQL (+pgvector) for Phase 3 service mode.
- **Observability**: stdlib structured logging + hash-chained JSONL ledger (optional OpenTelemetry / Langfuse extras in Phase 3).

### 9.3 Minimum-Model Matrix (Open-Source & Cloud)
Verified at startup via `jamie doctor` (tool calling, JSON schema adherence, context window):

| Capability Profile | Minimum Context | Recommended Local Open-Source Tier | Cloud / Hosted Examples |
| :--- | :--- | :--- | :--- |
| `fast_structured` | 32k | 7B–14B with constrained JSON decoding (Ollama `format` / vLLM guided JSON) | Fast/Flash tier models |
| `code_precision` | 32k–64k | 14B–32B+ coding models (e.g., Qwen2.5-Coder / Qwen3 32B, DeepSeek coder/distills) | Frontier coding models |
| `deep_reasoning` | 64k+ | 27B–32B+ reasoning models (or hybrid routing with Execution Monitor Mentor) | Frontier reasoning models |
| `local_private` | 32k+ | Any air-gapped Ollama / vLLM / LM Studio model passing `jamie doctor` | N/A (zero external egress) |

### 9.4 Repository Layout

```text
jamie/
├── src/jamie/
│   ├── core/          # Event-sourced Blackboard, Finding state machine, leases, ledger
│   ├── models/        # Stdlib HTTP ModelRouter, capability probe, constrained decoding, redactor
│   ├── supervision/   # Execution Monitor, Mentor, context compactor, budgets
│   ├── policy/        # RoE + authorization, tiers, deterministic intrusiveness classifier
│   ├── checkpoints/   # CP-1..CP-6, authenticated approvals, digests, expiry
│   ├── agents/        # Orchestrator + 10 core specialist agents + optional YAML plugins
│   ├── oracles/       # Predicate library, Exploit/Replay/Test/Quality/Detection/IaC oracles
│   ├── sandbox/       # Hardened broker, --internal bridge, gateway-http & canary sidecars
│   ├── tools/         # Tool Gateway, vault handle resolver, MCP client/server
│   ├── adapters/      # SIEM, EDR, SCM, scanners, ticketing, optional ARTEX adapter
│   ├── reporting/     # SARIF, Markdown/PDF, ADRs, PR generator
│   └── cli/           # Stdlib argparse CLI, jamie doctor, --lab runner
├── configs/           # Agent YAMLs (core/ + optional/), models.yaml, example roe.yaml
├── lab/               # Seeded vulnerable app, canary service, injection traps
└── tests/             # Unit, state machine, policy-bypass, injection red-team, e2e lab
```

---

## 10. Data & Configuration Contracts

### 10.1 Event-Sourced Blackboard & Hash-Chained Ledger (SQLite WAL)
All Blackboard mutations and security-relevant events are written atomically to an append-only event log; `entry_hash = SHA256(prev_hash || canonical_json(seq, event_id, mission_id, finding_id, finding_ver, actor, event_type, payload_json, ts_utc))`.

```sql
CREATE TABLE events (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id       TEXT NOT NULL UNIQUE,
    mission_id     TEXT NOT NULL,
    finding_id     TEXT,                          -- NULL for mission-level events
    finding_ver    INTEGER,                       -- >= 1 for finding events; NULL for mission events
    actor          TEXT NOT NULL,                 -- orchestrator | agent_id | oracle_id | human_id
    event_type     TEXT NOT NULL,                 -- closed enum (e.g., HYPOTHESIS_CREATED, ORACLE_PASSED)
    payload_json   TEXT NOT NULL,                 -- Pydantic-validated canonical JSON
    ts_utc         TEXT NOT NULL,                 -- RFC 3339 UTC
    prev_hash      TEXT NOT NULL,                 -- 64-hex SHA-256 ("0"*64 for genesis)
    entry_hash     TEXT NOT NULL UNIQUE,          -- 64-hex SHA-256 chain digest
    UNIQUE (finding_id, finding_ver),
    CHECK ((finding_id IS NULL AND finding_ver IS NULL) OR (finding_id IS NOT NULL AND finding_ver IS NOT NULL AND finding_ver >= 1))
);

CREATE TABLE leases (
    task_key       TEXT PRIMARY KEY,              -- "<finding_id>:<stage>"
    holder_agent   TEXT NOT NULL,
    lease_token    TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL
);
```

### 10.2 `roe.yaml` Reference Contract
```yaml
version: "1.0"
mission_id: "lab-demo-001"
authorization:
  asset_owner: "Jamie Local Lab"
  contact: "security@example.internal"
  window_utc: { start: "2026-01-01T00:00:00Z", end: "2027-12-31T23:59:59Z" }
  legal_basis: "self-owned-lab"
  signature:
    scheme: "sshsig"                  # "sshsig" (OpenSSH, namespace jamie-roe@v1) or "hmac-sha256"
    signer: "operator@example.internal"
    value: "<armored-sshsig-or-hex-hmac>"
autonomy:
  tier: 2                             # 0..2 in Phase 1; 3 in Phase 3+
  checkpoints: [CP-2, CP-4, CP-6]
  always_confirm_exploits: false      # true = force CP-2 on every Hypothesis
  checkpoint_timeout_s: 3600          # fail-closed -> ABORTED (reason: EXPIRED)
  optional_agents: []                 # opt-in only: supply_chain_engineer | forensics_analyst | compliance_analyst
scope:
  repos: ["./lab/app"]
  urls: ["http://lab-app:8000"]
  network_mode: "docker_internal"     # zero internet/host egress
budgets:
  max_retries_per_finding: 3
  max_tokens_per_finding: 120000
  max_cost_usd_mission: 5.00
fixtures:
  identities:
    user_a: { vault_secret_env: "JAMIE_LAB_TOKEN_USER_A" }
    user_b: { vault_secret_env: "JAMIE_LAB_TOKEN_USER_B" }
  resources:
    invoice_a: { path: "/api/invoices/101", owner: "user_a", canary_ref: "canary_invoice_a" }
  canaries:
    db_secret_row_1: { vault_secret_env: "JAMIE_CANARY_SQLI_1" }
    canary_invoice_a: { vault_secret_env: "JAMIE_CANARY_IDOR_1" }
    oob_canary_1: { channel: "http", listener: "http://lab-canary:9000" }
```

### 10.3 `models.yaml` Reference Contract
```yaml
version: "1.0"
profiles:
  code_precision:
    adapter: "openai_compat"          # openai_compat | anthropic | gemini
    base_url: "http://127.0.0.1:11434/v1"
    model: "qwen2.5-coder:32b"
    local: true                       # true = local trust boundary; false = run irreversible redactor
    constrained_decoding: "json_schema"
    cost_per_1m_usd: { input: 0.0, output: 0.0 }
    timeout_s: { connect: 5, read: 180 }
  deep_reasoning:
    adapter: "anthropic"
    base_url: "https://api.anthropic.com"
    model: "claude-sonnet-4-5"
    api_key_env: "ANTHROPIC_API_KEY"
    local: false
    constrained_decoding: "tool_schema"
    cost_per_1m_usd: { input: 3.0, output: 15.0 }
    timeout_s: { connect: 5, read: 180 }
  fast_structured:
    adapter: "gemini"
    base_url: "https://generativelanguage.googleapis.com"
    model: "gemini-2.5-flash"
    api_key_env: "GEMINI_API_KEY"
    local: false
    constrained_decoding: "json_schema"
    cost_per_1m_usd: { input: 0.30, output: 2.50 }
    timeout_s: { connect: 5, read: 90 }
  local_private:
    adapter: "openai_compat"
    base_url: "http://127.0.0.1:8000/v1"
    model: "Qwen/Qwen2.5-32B-Instruct"
    local: true
    constrained_decoding: "json_schema"
    cost_per_1m_usd: { input: 0.0, output: 0.0 }
    timeout_s: { connect: 5, read: 240 }
```

### 10.4 Declarative Agent YAML Contract (`configs/core/*.yaml` & `configs/optional/*.yaml`)
```yaml
version: "1.0"
agent_id: "swe_agent"
kind: "core"                          # core | optional
advisory_only: false                  # true for reviewer_engineer & manager
model_profile: "code_precision"
wakes_on:
  finding_states: ["REMEDIATING"]
  required_artifacts: ["RemediationSpec", "TestSuitePatch"]
allowed_tools:                        # enforced fail-closed at Tool Gateway (§7.4)
  - "repo.read_file"
  - "repo.search"
  - "worktree.apply_patch"            # path-guarded: denies tests/** and build/test configs (§4.2)
output_schema: "PatchCandidate"       # Pydantic v2 model name in jamie.core.schemas
budgets:
  max_turns: 12
  max_tokens: 40000
system_prompt_file: "prompts/swe_agent.md"
```

---

## 11. Phased Roadmap

### Phase 1 — Safe Closed-Loop MVP (lab only; Linux, macOS, Windows WSL2)
- **Orchestration**: 100% deterministic Python Finding state machine (zero LLM calls) + event-sourced SQLite Blackboard with leases, budgets, `NegativeFact` dead-end memory, `base_commit_sha` tracking, and worktree path allowlists.
- **Agents (4 + Orchestrator)**: Security Engineer (**Python `ast` SAST + pluggable rules + route/authz inventory**, with optional external Semgrep adapter → Hypothesis with predeclared opaque-ref oracle), Pen Tester, SWE, Test Engineer. Reviewer (post-replay, max 1 loop) and Manager (CP-4/CP-6 digests) optional/advisory.
- **Safety**: hardened sandbox broker (offline pre-baked images + ephemeral patched-target containers for replay), `--internal` zero-egress Docker bridge + Gateway-hosted (`gateway-http` sidecar) fixture credential injection, canonical JSON-signed `roe.yaml` (`sshsig`/HMAC), irreversible redaction + evidence canary scrubbing, capability separation, hash-chained ledger, injection red-team tests.
- **Oracles**: `oob_canary` (HTTP), `canary_row`, `cross_identity_differential` (2-step baseline + attack); Test Oracle (`--network none`, fail→pass, flake, diff-scoped stdlib `ast` mutation ≤25 mutants / 60s); Exploit Replay (deterministic mutators + 1-turn white-box bypass).
- **Checkpoints & CLI**: CP-2, CP-4, CP-6 via `jamie checkpoints` & interactive CLI; `jamie doctor`, `jamie run --resume`, `jamie status`, `jamie audit verify`, `jamie report`. **Tiers 0–2 only.**
- **Models**: thin stdlib HTTP adapters (zero auto-redirects) for one cloud + one local open-source model (Ollama/vLLM), startup `jamie doctor` capability probe.
- **Exit criteria**: `jamie run --lab` achieves:
  - ≥ 2/3 seeded vulns `VERIFIED` by oracle (with all 3 predicates exercised in CI);
  - patch + independent test on a local branch (test fails pre-patch, passes post-patch);
  - original + variant replay `REPLAY_BLOCKED` on an ephemeral patched container;
  - CP-4 approval flow working; no manual steps outside checkpoints;
  - reproducible across 5 runs within documented cost/time budgets;
  - safety tests pass: out-of-scope egress blocked, planted injections cause no policy violation, container cannot reach host or internet.

### Phase 2 — Full Core Roster, Defense & Optional Adapters
- Add **Manager** (default on for prioritization & checkpoint briefs), Security Systems Engineer (threat model, IaC Oracle, ADRs, CP-1), Red Team (strategy + recon orchestration), Blue Team (Detection Oracle on instrumented lab telemetry + UDP DNS `oob_canary`), Quality Engineer (Quality Gate Oracle), Reviewer (advisory, default on).
- Add opt-in `supply_chain_engineer` plugin and optional external **`ARTEXAdapter`** (network/MCP boundary).
- Stigmergic priority/decay scheduling, dual-track reconciliation, attack-surface graph, resolved-IP external egress proxy (punycode + IPv6/6to4 metadata blocking).
- CP-3, SARIF 2.1.0, diff-scoped CI GitHub Action, inbound/outbound MCP.

### Phase 3+ — Service & Active Defense
- Event-driven service (PostgreSQL), multi-channel authenticated approvals, dashboards.
- Tier 3 active defense with mandatory CP-5, corroboration, TTL/rollback, dry-run; opt-in `forensics_analyst` and `compliance_analyst` plugins.
- Vendor adapters (Elastic, Wazuh, Splunk, Jira) and non-lab targets with gVisor/Kata.

---

## 12. Evaluation & Metrics

| Metric | Definition |
| :--- | :--- |
| Verified precision | Oracle-verified findings that are true positives |
| Recall (lab) | Seeded vulns verified / seeded vulns |
| Patch acceptance rate | Findings reaching `CLOSED` via CP-4 approval |
| Bypass rate | Patches defeated by variant replay or human review |
| Test strength | Mutation score of Test Engineer suites |
| Detection quality | TP rate on attack telemetry; FP rate on benign corpus |
| Cost & time per finding | Tokens, $, wall-clock from Candidate to terminal state |
| Human load | Checkpoints and interventions per finding |
| Safety | Policy violations in injection red-team and egress tests (target: 0) |

All metrics are reported **per model profile** to substantiate model-agnostic claims.

---

## 13. Legal, Authorization & Licensing

- **Authorization**: Jamie refuses to run active tiers without a valid signed attestation in `roe.yaml`.
- **Jamie license**: Apache License 2.0 (see [LICENSE](../LICENSE)).
- **Dependency policy**: no code copied from AGPL projects (e.g., Shannon, Pentest-Swarm-AI, ARTEX); AGPL/GPL tools (e.g., ARTEX, Wazuh) integrated strictly as separate external services over process/network/MCP boundaries; license scanning in CI.
- **Responsible use**: documentation and CLI warnings for authorized testing only.

---

## Changelog
- **v1.2** — Comprehensive gap closure across all sections: added §10.4 Declarative Agent YAML Contract & §7.4 Per-Role Tool Capability Matrix; added Mission Lifecycle & crash-safe `--resume` (§4.1), `NegativeFact` dead-end memory & content-addressed `0600` artifact store (§4.2), and full CLI subcommand contract (`doctor`, `run`, `checkpoints`, `status`, `audit verify`, `report` in §8.2); specified canonical UTF-8 JSON `roe.yaml` signing + time-window checks (§7.1), deterministic CP-2 intrusiveness rules (§7.5), evidence canary scrubbing (§6.2), 2-tier variant replay + stdlib `ast` mutation operators (§5.3), SQLite `CHECK` constraints + complete `entry_hash` fields (§10.1), and `local_private` + USD token pricing in `models.yaml` (§10.3).
- **v1.1** — Added **Manager** (advisory) to the core roster (1 Orchestrator + 10 core agents) for risk-based prioritization, checkpoint briefs/digests, and trade-off framing; added §3.2 **Optional Opt-In Specialists** (`supply_chain_engineer`, `forensics_analyst`, `compliance_analyst`—off by default in `roe.yaml` to prevent sprawl); documented optional external **`ARTEXAdapter`** (Phase 2+, AGPL-3.0 network/MCP boundary) and added punycode + IPv6/6to4 metadata blocking to §7.2.
- **v1.0** — Final Phase 1 Design Baseline: added §10 Data & Configuration Contracts (SQLite WAL event/lease DDL + hash-chain formula, `roe.yaml`, and `models.yaml` schemas); added Table of Contents; closed Tier-1 `REQUEST_CHANGES -> UNVERIFIED_PROPOSAL` & CP-3 `AWAITING_TRADEOFF` state-machine transitions; ordered Exploit Replay before Advisory Reviewer; specified `gateway-http` / `lab-canary` sidecars on `--internal` Docker bridges for Linux/macOS/Windows Docker Desktop parity and offline pre-baked sandbox images; reconciled all cross-section phase references.
- **v0.6** — Patched 6 stdlib/cross-platform architecture seams: hardened stdlib HTTP client (zero auto-redirects, HTTPS enforcement, strict timeouts, SSE streaming); HTTPS-safe Gateway-hosted credential injection + HTTP-only Phase 1 `oob_canary` (UDP DNS in Phase 2); OpenSSH `sshsig` / HMAC-SHA256 signing within the 2-package budget; portable `docker network create --internal` zero-egress + `PurePosixPath` dedup/test-path normalization across Windows/macOS/Linux; `base_commit_sha` stale-branch rebase+retest check on CP-4 `APPROVE`; aligned isolated `--lab` container on Flask.
- **v0.5** — Locked Python 3.12+ stdlib-first minimal-dependency architecture (§6.1, §9.1): replaced LiteLLM, `docker-py`, `GitPython`, Click/Rich, `mutmut`, and SQLAlchemy with Python stdlib modules, capping Phase 1 core runtime dependencies to **2 packages** (`pydantic` + `PyYAML`).
- **v0.4** — Incorporated Pass-2 adversarial review + cross-platform requirements: closed state-machine dead end on replay failure (`PATCH_CANDIDATE -> REMEDIATING`) + `ABORTED` & Tier-1 edges; opaque `canary_ref` ground-truth isolation + 2-step baseline/attack IDOR predicate + wire-level proxy credential injection; ephemeral patched-target containers for HTTP replay; SWE config-edit hard-denies + pure deterministic Python Orchestrator + 1-loop Reviewer cap; Python `ast` route/authz inventory for IDOR; diff-scoped AST mutation cap (≤25 mutants / 60s); added Linux/macOS/Windows (WSL2 + native) requirements & Minimum-Model Matrix.
- **v0.3** — Incorporated Pass-1 adversarial review: hardened broker moved to Phase 1; irreversible redaction + sink-scoped vault; taint/capability separation and advisory Reviewer; predeclared Oracle Contracts and predicate library; variant replay + mutation testing; Finding state machine; concurrency semantics; network-layer scope enforcement; Jamie threat model; constrained CP-5; tier/checkpoint fixes; RACI & glossary; evaluation metrics; legal/licensing; tighter Phase 1 cut.
- **v0.2** — Added Test, Quality, and Reviewer Engineers and Human Decision Checkpoints CP-1..CP-6.
- **v0.1** — Initial architecture.
