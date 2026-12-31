# Jamie Implementation Status

This table tracks what runs deterministically out of the box today versus what requires external inputs or remains on the roadmap. Updated on every release.

| Capability | Status | Notes |
| :--- | :--- | :--- |
| Deterministic Orchestrator & Finding State Machine | **Implemented** | Zero-LLM transitions, deduplication, retry/rework caps, crash-resumable SQLite WAL Blackboard |
| SHA-256 Hash-Chained Audit Log & Durable Oracle MAC | **Implemented** | Per-mission HMAC-derived oracle MACs + key commitment verified by `jamie audit verify --hmac-key-env` |
| Fail-Closed RoE Signing & Scope Enforcement | **Implemented** | `jamie roe sign`, UTC active-window check, canonical `repo_in_scope`, metadata IP blocking |
| HMAC-Signed Human Checkpoints (`CP-1`–`CP-6`) | **Implemented** | Default-on for all live runs; mission-key-bound, persistent nonce replay protection, fail-closed timeout |
| Pure-Stdlib Python AST SAST & Pluggable Rules | **Implemented** | CWE-89, CWE-78 (with `shlex.quote` precision), CWE-94, CWE-502, CWE-22 (with containment/basename guards) |
| Route & Missing-Auth Discovery (`ast_routes`) | **Implemented** | Flask/FastAPI/Blueprint decorators + stdlib `http.server`; flags all non-public unauthenticated routes |
| IaC Static Checks (Dockerfile, K8s, Terraform, Compose) | **Implemented** | Persisted on Blackboard and rendered in Markdown, JSON, and SARIF 2.1.0 reports |
| Blue Team Detection-as-Code Oracle | **Implemented** | Evaluates rules against external versioned `configs/telemetry_corpus.yaml` (or `--telemetry-corpus`) |
| Multi-Model Per-Role Routing & Secret/Canary Redactor | **Implemented** | Distinct default profiles (`security_engineer` vs `reviewer_engineer` vs `manager`); fail-closed JSON reviewer |
| `jamie scan` DevSecOps CLI & Optional Sibling Adapters | **Implemented** | Zero-config `jamie scan [target] --format sarif --fail-on high`, plus stdlib `PurpleGuardAdapter` and `DoorkeeperClient` with fail-closed fallback |
| `jamie resume` Post-CP-4 Verification / Patch / Replay | **Fail-Closed (Evidence-Driven)** | Requires real `--verify-cmd`, actual `git diff` (or path-guarded `--models` LLM worktree patcher), and real AST/test re-scan; never fabricates green trails |
| GitHub Action (Composite Scan + SARIF) | **Implemented** | `.github/actions/jamie-scan/action.yml`, dogfooded on `src/` on every push via `.github/workflows/self-action.yml` |
| Inbound MCP Server (`jamie mcp`) | **Implemented** | Pure-stdlib JSON-RPC 2.0 over stdio for Claude Code / Cursor (0 new deps; exposes `jamie_scan`, `jamie_run_lab`, `jamie_status`, `jamie_audit_verify`, `jamie_report`) |
| Tier 3 Active Defense Controller | **DRY_RUN Default** | Requires >=2 telemetry signals, signed playbook, CP-5 hash binding, TTL rollback; `DRY_RUN` unless executor supplied |
| Autonomous LLM Exploit Generation (Live Container Targets) | **Roadmap** | Optional `--models` SWE worktree patching is implemented; live autonomous exploit synthesis against external containers (Juice Shop/DVWA) remains roadmap |
| Live Enterprise Adapters (SIEM/EDR/Jira/Slack) | **Roadmap (Phase 3+)** | Interface stubs exist; deferred until core loop is proven |
