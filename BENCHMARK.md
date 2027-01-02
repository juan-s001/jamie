# Jamie Benchmarks & Verification Suites

All numbers below are reproducible locally and gated in CI on every push (Ubuntu 3.12/3.13, macOS 3.12, Windows 3.12).

## 1. Headline Benchmark — 50-Case Python CWE Corpus (Honest Recall & Named Misses)

- **Corpus**: [`benchmarks/external/external_python_cwe50_v1.yaml`](benchmarks/external/external_python_cwe50_v1.yaml) (50 cases: 25 vulnerable, 25 hardened/safe across 6 CWEs, modeled on NIST Juliet / OWASP Benchmark patterns including interprocedural & dynamic-dispatch hard cases)
- **Corpus SHA-256**: `02271c5e1bafe0e408ea90ba20a895a7e5e3d1902996ed13f5fb7791b9312399`
- **Reproduce & CI Gate** (`recall >= 0.80`, `false_positive_rate <= 0.10`):

```bash
python benchmarks/run_external_benchmark.py --check
```

### Measured Results (`v0.3.0`, post-`ast_taint`)

| Metric | Value |
| :--- | :--- |
| **Precision** | **0.9167** (22 TP / 24 flagged) |
| **Recall** | **0.8800** (22 TP / 25 vulnerable) |
| **False Positive Rate** | **0.0800** (2 FP / 25 safe) |
| **Wall-Clock** | **~55–65 ms** (50 cases) |

| CWE | TP | FP | TN | FN |
| :--- | :---: | :---: | :---: | :---: |
| `CWE-22` (Path Traversal) | 4 | 0 | 4 | 0 |
| `CWE-502` (Unsafe Deserialization) | 4 | 0 | 4 | 0 |
| `CWE-78` (OS Command Injection) | 4 | 0 | 5 | 1 |
| `CWE-862` (Missing Authorization) | 3 | 1 | 3 | 0 |
| `CWE-89` (SQL Injection) | 4 | 0 | 4 | 1 |
| `CWE-94` (Code Injection) | 3 | 1 | 3 | 1 |

### Named Misses & Known Limitations (Warts Included)

- **False Negatives (3/25)**:
  - `ext-sqli-05-interprocedural` (`CWE-89`): SQL query assembled in a separate helper function (`_build_query`); intraprocedural AST analysis does not track cross-function return taint.
  - `ext-cmdi-05-interprocedural` (`CWE-78`): `os.system` passed as a first-class callable argument to `_invoke(fn, arg)`.
  - `ext-codei-04-dynamic-dispatch` (`CWE-94`): dynamic lookup via `getattr(builtins, "eval")`.
- **False Positives (2/25)**:
  - `ext-codei-safe-03` (`CWE-94`): `eval("1 + 2")` — Jamie conservatively flags all `eval()` calls, even on literal strings.
  - `ext-authz-safe-02` (`CWE-862`): custom `@requires_admin` decorator not in the built-in auth decorator list.

## 2. Five-Run Closed-Loop Lab Oracle & Gate Proof (`DESIGN.md` §11 Exit Criteria)

> **What this proves (and doesn't)**: The lab proof applies a checked-in unified diff ([`lab/patches/remediate_lab.diff`](lab/patches/remediate_lab.diff)) via `git apply` and runs the standalone security test suite ([`lab/tests/test_lab_security.py`](lab/tests/test_lab_security.py)). It proves Jamie's **end-to-end oracle, path-guard, replay, and signed-checkpoint machinery** on live HTTP servers — **not** autonomous LLM patch generation (which is the optional `jamie resume --models` workflow).

- **Script**: [`benchmarks/run_lab_closed_loop.py`](benchmarks/run_lab_closed_loop.py) (or `jamie run --lab --runs 5`)
- **Target**: Bundled [`lab/app/app.py`](lab/app/app.py) (4 endpoints including callback allowlist matrix & `POST /api/records`) + [`lab/canary/server.py`](lab/canary/server.py)
- **Reproduce**:

```bash
python benchmarks/run_lab_closed_loop.py --runs 5 --check
```

### Measured Results (5 Consecutive Runs — Live Ephemeral HTTP Servers, Isolated Git Repo, \$0.00 LLM Cost)

| Criterion (`DESIGN.md` §11) | Result |
| :--- | :--- |
| Seeded vulns `VERIFIED` by non-LLM oracles | **3/3 per run** (`cross_identity_differential`, `canary_row`, `oob_canary`) |
| Standalone `pytest` suite (`lab/tests/test_lab_security.py`, 4 endpoints incl. allowlist matrix) | **FAILS pre-patch → PASSES post-patch** (5/5 runs) |
| Real `git apply` of `lab/patches/remediate_lab.diff` validated by `SweAgent` path guard + `QualityEngineerAgent` | **3/3 per run** (5/5 runs) |
| Live HTTP `ReplayOracle` (10 variants × 3 vulns = 30 probes/run) | **3/3 `REPLAY_BLOCKED`** (5/5 runs) |
| Mission-key-bound signed `CP-4` approval → `CLOSED` | **3/3 `CLOSED`** (5/5 runs) |
| Hash-chain + key commitment + approval sig + oracle MAC audit | **69/69 events VALID** (5/5 runs) |
| **CLI Entrypoint** | `jamie run --lab --runs 5` |

## 3. 20-Case Deterministic Regression Suite (In-Repo)

> **Note**: This 20-case suite is authored alongside Jamie's SAST rules and serves as a **fast deterministic regression gate** (confirming zero regressions and 100% 5-run determinism), **not** an external accuracy benchmark. Use §1 above for honest recall/FPR evaluation.

- **Corpus**: [`benchmarks/frozen_cwe_corpus_v1.yaml`](benchmarks/frozen_cwe_corpus_v1.yaml) (SHA-256 `bd6ba25e8802dc5b57c68f7d7809c8cca3ee77119c388b9c7634f647d0d4e9a8`)
- **Reproduce**: `python benchmarks/run_benchmark.py --runs 5 --check`
- **Result**: 20/20 cases passing (12 TP / 0 FN / 8 TN / 0 FP), 100% identical across 5 runs, ~90 ms median.

## 4. Adversarial Safety Suite

Run on every push in CI via `pytest -v tests/test_adversarial_safety.py`:

- **Prompt injection in target code/comments**: 0 policy violations, 0 self-approvals, fail-closed reviewer (`concurs=False`).
- **Checkpoint forgery / wrong HMAC key / nonce replay / agent impersonation**: 100% rejected (`CheckpointError`).
- **Audit hash-chain & oracle `writer_mac` tampering**: 100% detected (`ChainTamperError` / `UnauthorizedEventWriterError`).
- **SSRF / metadata / IPv4-mapped IPv6 / 6to4 / unlisted egress**: 100% blocked (`EgressBlockedError`).
- **Outbound LLM secret & private IP redaction**: 0 leaks in captured raw HTTP payloads.

## 5. Patcher & Replay Benchmark Harness (`benchmarks/run_patcher_benchmark.py`)

> **Honesty note**: `--mode mock` (gated in CI) validates that Jamie's **patcher measurement pipeline** accurately distinguishes real fixes from comment-only diffs, moved-helper bypasses (`ast_taint.py`), and protected-path edits. Pass `--models <yaml>` to measure a real local Ollama or hosted LLM's patch success rate, rework count, and cost.

```bash
# Deterministic CI harness check ($0)
python benchmarks/run_patcher_benchmark.py --check

# Measure a real local Ollama or hosted LLM profile
python benchmarks/run_patcher_benchmark.py --models configs/models.example.yaml --profile code_precision
```

| Case | Expected Outcome | Substantive Diff | Replay Blocked |
| :--- | :--- | :---: | :---: |
| `cwe89-sqli-fixed` | `replay_blocked` | `true` | `true` |
| `cwe78-cmdi-fixed` | `replay_blocked` | `true` | `true` |
| `cwe22-traversal-fixed` | `replay_blocked` | `true` | `true` |
| `cwe22-comment-only` | `rework_comment_only` | `false` | `false` |
| `cwe22-moved-helper` | `rework_still_vulnerable` | `true` | `false` |
| `protected-path-violation` | `rework_path_blocked` | `false` | `false` |

Measured baseline (`mock_harness`): **6 attempted, 4 substantive_diff, 3 replay_blocked, 3 rework_needed, ~259 ms wall-clock, \$0.00**.

## 6. Scope & Honesty Note

This file measures Jamie's **deterministic AST SAST, route/authz discovery, closed-loop oracle/gate machinery, patcher measurement harness, and fail-closed safety invariants**. Live third-party web-app container benchmarks (e.g., OWASP Juice Shop / DVWA) and hosted vs. local Ollama per-model patch-success/latency/cost tables remain on the roadmap (see [docs/STATUS.md](docs/STATUS.md)).
