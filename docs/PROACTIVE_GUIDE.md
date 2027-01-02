# Proactive White-Box AI Guide (`jamie hunt` & `jamie watch`)

Jamie's proactive mode lets you run a **white-box Red-Team vs. Skeptic AI loop** against your own codebase before an attacker does. It combines 5 pillars:

1. **Multi-Language White-Box Context Graph** — Python (AST), JavaScript/TypeScript, Go, Java, Rust, and C/C++, plus IaC amplifiers (Dockerfile, Kubernetes, Terraform).
2. **Pluggable YAML Attack-Chain Playbooks** — 5 built-in playbooks (`jamie chains list`) plus any custom `.yaml` playbooks in your repo.
3. **Multi-Model Red-vs-Skeptic Arena** — A Red-Team LLM proposes a concrete chain in strict JSON, a deterministic validator rejects hallucinated paths or out-of-range lines at `$0`, and a distinct Skeptic LLM tries to disprove it.
4. **Multi-Ecosystem CVE Reachability** — Offline-first OSV JSON (`--osv-dir`) or explicit opt-in `--osv-online` across Python (`requirements*.txt`, `pyproject.toml`), JS/TS (`package.json`), Go (`go.mod`), and Rust (`Cargo.toml`).
5. **Incremental Watch Mode** — `jamie watch --state-db` persists finding fingerprints in SQLite so scheduled runs report only *new* drift.

> **Honest verification level (experimental / unbenchmarked):** The multi-language Context Graph (outside Python AST) uses regex heuristics and has not yet been externally benchmarked for precision/recall. Arena verdicts that survive Skeptic review are labeled `verification_level: "architectural_risk"`—they are *not* `oracle_verified` until reproduced by an independent oracle or verifier command.

---

## 1. Zero-Cost Deterministic Hunt (No API Keys, No Network)

```bash
# List all built-in attack-chain playbooks (works from any pipx/pip install)
jamie chains list

# Validate built-in + custom playbooks
jamie chains validate --chains-dir ./my-chains

# Run Context Graph + Chain Playbooks + Invariants (no LLM calls, $0)
jamie hunt /path/to/your/repo --json
```

---

## 2. Local `$0` Setup (Ollama / vLLM: Nemotron, Qwen, Llama)

Save this as `models.local.yaml`:

```yaml
version: "1.0"
profiles:
  deep_reasoning:
    adapter: openai_compat
    base_url: "http://127.0.0.1:11434/v1"
    model: "qwen2.5-coder:32b"       # or nemotron / llama3.1:70b
    local: true
    constrained_decoding: json_schema
    cost_per_1m_usd: { input: 0.0, output: 0.0 }
    timeout_s: { connect: 5, read: 180 }

  reviewer_fast:
    adapter: openai_compat
    base_url: "http://127.0.0.1:11434/v1"
    model: "llama3.1:8b"             # distinct model for Skeptic pass
    local: true
    constrained_decoding: json_schema
    cost_per_1m_usd: { input: 0.0, output: 0.0 }
    timeout_s: { connect: 5, read: 120 }
```

Run the local Red-vs-Skeptic hunt:

```bash
jamie hunt /path/to/your/repo \
  --models models.local.yaml \
  --red-profile deep_reasoning \
  --skeptic-profile reviewer_fast \
  --json
```

---

## 3. Cloud Multi-Model Setup (Claude vs. Gemini / GPT)

All code slices are passed through Jamie's `Redactor` before any outbound call. Set API keys in environment variables—never in YAML.

Save this as `models.cloud.yaml`:

```yaml
version: "1.0"
profiles:
  deep_reasoning:
    adapter: anthropic
    base_url: "https://api.anthropic.com"
    model: "claude-sonnet-4-5"
    api_key_env: "ANTHROPIC_API_KEY"
    local: false
    constrained_decoding: tool_schema
    cost_per_1m_usd: { input: 3.0, output: 15.0 }
    timeout_s: { connect: 5, read: 180 }

  reviewer_fast:
    adapter: gemini
    base_url: "https://generativelanguage.googleapis.com"
    model: "gemini-2.5-flash"
    api_key_env: "GEMINI_API_KEY"
    local: false
    constrained_decoding: json_schema
    cost_per_1m_usd: { input: 0.30, output: 2.50 }
    timeout_s: { connect: 5, read: 90 }
```

```bash
export ANTHROPIC_API_KEY="..."
export GEMINI_API_KEY="..."

jamie hunt /path/to/your/repo \
  --models models.cloud.yaml \
  --red-profile deep_reasoning \
  --skeptic-profile reviewer_fast \
  --max-budget-usd 2.00 \
  --json
```

---

## 4. Custom Attack-Chain Playbooks & Architectural Invariants

Create `./my-chains/payment_bypass.yaml`:

```yaml
id: chain-payment-webhook-bypass
title: Unverified Payment Webhook Triggering State Change
severity: critical
cwes: ["CWE-345", "CWE-862"]
match:
  entrypoint_path_regex: "^/api/(billing|webhook)"
  http_methods: ["POST"]
  require_missing_auth: true
red_team_focus: >
  Trace whether an unauthenticated caller can forge a payment webhook
  and advance order or subscription state without HMAC verification.
skeptic_disproof_checklist:
  - Is a constant-time webhook signature check enforced before state mutation?
  - Are duplicate event IDs rejected for replay protection?
```

Create `./invariants.yaml`:

```yaml
version: "1.0"
invariants:
  - id: inv-admin-auth-required
    description: All /api/admin routes must enforce an explicit auth guard.
    kind: require_auth_on_route
    pattern: "^/api/admin"

  - id: inv-no-docker-root
    description: Service containers must not run as root.
    kind: forbid_iac_rule
    pattern: "IAC-DOCKER-ROOT|ROOT_USER"
```

Run both together:

```bash
jamie hunt /path/to/your/repo \
  --chains-dir ./my-chains \
  --invariants ./invariants.yaml \
  --json
```

---

## 5. Multi-Ecosystem CVE Reachability (Offline-First)

By default, Jamie makes **no** outbound network calls for CVE data.

```bash
# Offline: point to a local directory of OSV JSON advisory files
jamie hunt /path/to/your/repo --osv-dir ./osv-advisories --json

# Online (explicit opt-in): query api.osv.dev over HTTPS
jamie hunt /path/to/your/repo --osv-online --json
```

Each matched dependency is classified using the Context Graph as:
- `REACHABLE` — imported in a file reachable from an exposed entrypoint.
- `IMPORTED` — imported in source code, not linked to a discovered entrypoint.
- `LOCKFILE_ONLY` — declared in `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, or `Cargo.toml` without a matching import.

---

## 6. Always-On Incremental Watch Mode (`jamie watch`)

```bash
# First run records baseline fingerprints in SQLite and outputs new_fingerprints
jamie watch /path/to/your/repo \
  --state-db .jamie/watch_state.db \
  --once \
  --chains-dir ./my-chains \
  --invariants ./invariants.yaml \
  --json

# Subsequent runs output ONLY newly introduced drift (new_fingerprints: [])
```

To run this on a schedule in GitHub Actions, copy [`.github/workflows/proactive-watch.example.yml`](../.github/workflows/proactive-watch.example.yml) into `.github/workflows/proactive-watch.yml` and configure your repository secrets if enabling `--models`.
