# Open-Source Security Agent Ecosystem Analysis

A review of leading open-source security AI agent repositories on GitHub—what works in production, what breaks, and what we should adopt into our design.

---

## 1. Landscape Comparison *(GitHub snapshot: Dec 2026)*

| Repository | Focus | Stack & License | Standout Architectural Patterns | Key Limitations / Gaps |
| :--- | :--- | :--- | :--- | :--- |
| **[usestrix/strix](https://github.com/usestrix/strix)** (~81.7k ★) | White/Black-box AI Pentesting + Auto-Fix | Python + Go (Bubble Tea TUI), LiteLLM · `Apache-2.0` | Graph of Agents, Caido HTTP proxy + Playwright browser + Python PoC runtime, OpenAPI/Postman contract-aware testing, PR diff-scoped CI scans, SARIF 2.1.0, `SKILL.md` skills for coding agents | Offense/AppSec-centric; no Blue Team detection engineering, SIEM/active defense, or systems/IaC architecture agent |
| **[KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon)** (~55.1k ★) | White-box Web/API AI Pentester | TypeScript + Temporal + Docker · `AGPL-3.0` | **"No exploit, no report"**; dual-track Agentic SAST + Live Recon merged via a **Finding Reconciliation** stage; read-only repo mount + writable overlay; Temporal-backed resumable workspaces | No built-in remediation (in OSS), no Blue Team/detection loop, no infrastructure/architecture hardening |
| **[BaaRai/ARTEX](https://github.com/baarai/artex)** (~51.5k ★) | Self-Hosted Autonomous Pentesting | Go + Next.js + PostgreSQL + Docker · `AGPL-3.0` | **Two linked graphs** (Asset + Exploration with negative facts); recording proxy + multi-identity replay; task-scoped OOB correlation; Landlock + punycode/IPv6-6to4 metadata egress guard; Ghidra sidecar | Purely offensive (no SWE patching, Test/Quality/Reviewer, Blue Team Detection-as-Code, or IaC hardening); heavy stack + AGPL-3.0 |
| **[vxcontrol/pentagi](https://github.com/vxcontrol/pentagi)** (~36.7k ★) | Autonomous Multi-Agent Pentesting | Go + React + Postgres/pgvector + Neo4j · `MIT` | **3-tier memory** (pgvector LTM, working, episodic) + Graphiti/Neo4j knowledge graph; **ChainAST context summarization**; **Execution Monitor ("Mentor/Adviser")** that breaks tool loops; OpenTelemetry + Langfuse | Heavy infrastructure footprint for local runs; purely offensive pentesting (no SWE/Blue Team/SecSysEng) |
| **[aliasrobotics/CAI](https://github.com/aliasrobotics/CAI)** (~9.9k ★, archived) | General Cybersecurity AI Framework (Offense + Defense) | Python · `MIT` | 15+ specialized roles (Red, Defender, Forensics, APT); **multi-scaffold blackboard**; 4-layer prompt-injection defense; extensive empirical benchmarks (CAIBench) | Archived (moved to commercial CSI); highlights real-world data-sovereignty and prompt-injection risks |
| **[samugit83/redamon](https://github.com/samugit83/redamon)** (~3.9k ★) | Recon -> Exploit -> Auto-Fix Platform | Python + Neo4j + Kali Sandbox · `MIT` | Living **Neo4j attack-surface graph**; end-to-end **CypherFix (triage) -> CodeFix Agent -> GitHub PR**; **Docker-Socket Broker** (filtering proxy for pinned tool images) + Memory Governor; **Bidirectional MCP** | Heavy stack (8+ containers); still primarily pentest -> code patch rather than continuous Blue Team + architecture defense |
| **[Armur-Ai/Pentest-Swarm-AI](https://github.com/Armur-Ai/Pentest-Swarm-AI)** (~3.8k ★) | Stigmergic Swarm Pentester | Go + pgvector + SQLite · `AGPL-3.0` | **Stigmergic Blackboard** (pheromone-weighted findings with decay + decentralized agent trigger predicates); **Non-LLM Verification Oracles** (OOB / differential / timing); fail-closed egress guard; bundled vulnerable labs (crAPI, Juice Shop) | Focused on web/API offensive testing; no defensive/Blue Team or SWE remediation loop |
| **[M507/AI-SOC-Agent (SamiGPT)](https://github.com/M507/ai-soc-agent)** & **[ai-purple-team-lab](https://github.com/drewmiller5/Purple-Team-Project)** | Blue Team SOC / Live Purple Team | Python + Elastic/Wazuh + MCP · `MIT` | **Vendor-neutral defensive APIs** (`SIEMClient`, `EDRClient`, `CaseManagementClient`); **Detection-as-Code** review/sync workflow; **HITL Approval Queue**; separated privilege tokens across Red/Blue/Infra; referee-enforced win conditions | Disconnected from source code, IaC, and software engineering remediation |

---

## 2. Top Architectural Lessons to Adopt

### 1. Non-LLM Verification Oracles (from *Pentest-Swarm-AI*, *Shannon*, *AI Purple Team Lab*)
Never trust an LLM to judge whether its own exploit or patch succeeded.
- **For Offense (Pen Test)**: Use deterministic verification oracles (out-of-band callbacks, differential responses, exit codes, captured state changes) before marking a finding `VERIFIED`.
- **For Defense (SWE & Blue Team)**: Require failing-then-passing regression tests for patches, and replay the PoC against the Blue Team's Sigma/Falco/Wazuh rule to deterministically confirm alert firing.

### 2. Stigmergic Blackboard + Trigger Predicates (from *Pentest-Swarm-AI* & *CAI*)
A rigid sequential pipeline stalls on its slowest stage and can't react dynamically to mid-run discoveries.
- Instead of hardcoding `A -> B -> C`, let agents subscribe to **typed Blackboard state transitions** (e.g., *any `VerifiedFinding` wakes both Blue Team and Security Engineer concurrently*; *a new `Asset` or `AuthToken` wakes Red Team to check lateral movement*).
- Attach **priority/decay weights** so dead-end hypotheses naturally expire instead of burning tokens.

### 3. Dual-Track Recon + Finding Reconciliation (from *Shannon* & *RedAmon*)
Running *Agentic Code/Architecture Analysis* in parallel with *Dynamic/Live Recon* and merging them in a **Reconciliation & Deduplication** stage dramatically reduces duplicate effort and grounds exploit hypotheses in real trust boundaries.

### 4. Execution Monitor & Loop-Breaking "Mentor" (from *PentAGI*)
Agents—especially smaller or local open-weight models—get stuck repeating failing tool calls.
- Track per-agent tool-call counts and repeated invocations.
- When a threshold is hit (e.g., same tool >N times without state progress), automatically invoke a **Mentor/Supervisor check** (optionally routed to a stronger reasoning model) to inject alternative strategy guidance or abort the branch.

### 5. Structured Context Compaction (from *PentAGI*)
Security tools (nmap, Semgrep, HTTP dumps, build logs) produce massive outputs that blow up context windows.
- Implement structured **tool-call-preserving compaction** (keeping recent tool-call/response pairs intact while summarizing older sections and truncating oversized raw tool outputs to disk artifacts referenced by path/ID).

### 6. Hardened Sandbox Control Plane (from *RedAmon*, *Shannon*, *ARTEX*, *AI Purple Team Lab*)
- **No raw `docker.sock` for agents**: Route container spawns through a **filtering Docker Broker** that only permits pinned, pre-baked tool images with strict CPU/RAM/network-egress caps.
- **Read-only repo mount + path-guarded worktrees**: Offensive/analysis/advisory agents see the repo read-only; only the **SWE Agent** (application code, hard-denied from test/build configs) and **Test Engineer** (`tests/**/test_*.py` only) write in separate isolated git worktrees.
- **Privilege & Egress Separation**: Separate auth tokens across Offensive, Defensive, and Infrastructure planes, plus punycode domain normalization and IPv6/6to4 cloud metadata egress blocking.

### 7. Bidirectional MCP + `SKILL.md` Interoperability (from *RedAmon*, *Strix*, *SamiGPT*)
- **Outbound MCP / External Adapters**: Consume external scanners, SIEMs, GitHub, and optional external offensive engines (like self-hosted **ARTEX** over a process/network boundary) without copying AGPL/GPL code.
- **Inbound MCP / Skills**: Expose the swarm itself as an MCP server (and/or CLI + SARIF 2.1.0 output) so developers can trigger it from CI/CD, Claude Code, Cursor, or Antigravity.

### 8. Model Safeguards & Data Sovereignty (from *CAI* & *Shannon*)
- **Empirical reality**: Several frontier cloud LLM providers actively block or interrupt offensive security workloads unless verified, and operators risk leaking sensitive internal hostnames/secrets to third-party APIs.
- **Design implication**: First-class **local/self-hosted model support** (Ollama / vLLM / OpenAI-compatible) and **irreversible secret + oracle-canary redaction** at the Model Router boundary are essential.

### 9. Bundled Safe Benchmark Targets (from *Pentest-Swarm-AI* & *AI Purple Team Lab*)
Ship a built-in `--lab` mode (an isolated vulnerable app + OOB canary listener + credential-injecting sidecar on a zero-egress `--internal` Docker bridge) so anyone can test, demo, and benchmark the entire closed loop safely out of the box.

### 10. Negative-Fact Memory & Multi-Identity Replay (from *ARTEX*)
- Record exhausted hypotheses as scoped **Negative Facts** on the Blackboard so agents never burn tokens re-probing verified dead ends across retries or resumed runs.
- Prove broken-authorization / IDOR bugs deterministically using **2-step multi-identity baseline + differential replay** rather than LLM guesswork.

---

## 3. The Strategic Gap Jamie Owns

Across the entire ecosystem, there is a clear split:
- **Offensive swarms** (*Strix, Shannon, ARTEX, PentAGI, Pentest-Swarm-AI, RedAmon*) excel at finding and proving bugs, with some adding code patches—but they ignore **architecture/IaC hardening**, **independent Test/Quality/Reviewer assurance**, and **Blue Team detection/active defense**.
- **Defensive/SOC agents** (*SamiGPT, AI Purple Team Lab*) excel at alert triage and detection rules—but they don't touch **source code, threat models, or SWE remediation**.

By unifying **Orchestrator + Manager + Security Systems Engineering + Red/Pen Test + Blue Team + Security Engineer/SWE + Test/Quality/Reviewer Engineers** on an **event-sourced blackboard with predeclared non-LLM verification oracles and fail-closed Human Decision Checkpoints (`CP-1`–`CP-6`)**, **Jamie** fills the missing category: a **Python 3.12+ stdlib-first, model-agnostic, closed-loop Active Defense & Hardening Swarm**.
