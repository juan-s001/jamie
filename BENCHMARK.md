# Jamie Benchmarks

All numbers below are reproducible locally and gated in CI on every push (Python 3.12 and 3.13).

## 1. Frozen Python CWE Corpus (`v1.0`)

- **Corpus**: [`benchmarks/frozen_cwe_corpus_v1.yaml`](benchmarks/frozen_cwe_corpus_v1.yaml)
- **SHA-256**: `bd6ba25e8802dc5b57c68f7d7809c8cca3ee77119c388b9c7634f647d0d4e9a8`
- **Reproduce**:

```bash
python benchmarks/run_benchmark.py --runs 5 --check
```

### Measured Results (5 Consecutive Runs, Deterministic Path — \$0.00 LLM Cost)

| Metric | Result |
| :--- | :--- |
| Total Cases | 20 (12 vulnerable positives, 8 safe/sanitized negatives) |
| True Positives / False Negatives | 12 / 0 |
| True Negatives / False Positives | 8 / 0 |
| **Precision** | **1.0000** |
| **Recall** | **1.0000** |
| **False Positive Rate** | **0.0000** |
| **5-Run Determinism** | **100% identical** (`deterministic_across_runs: true`) |
| **Median Wall-Clock** | **~89 ms** |

### Per-CWE Breakdown

| CWE | Category | TP | FP | TN | FN |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `CWE-89` | SQL Injection | 2 | 0 | 1 | 0 |
| `CWE-78` | OS Command Injection (incl. `shlex.quote` precision) | 2 | 0 | 2 | 0 |
| `CWE-94` | Dynamic Code Execution (`eval`/`exec`) | 1 | 0 | 1 | 0 |
| `CWE-502` | Unsafe Deserialization (`yaml.load`) | 1 | 0 | 1 | 0 |
| `CWE-22` | Path Traversal (incl. `is_relative_to` & `basename` guards) | 4 | 0 | 2 | 0 |
| `CWE-862` | Missing Route Authorization | 2 | 0 | 1 | 0 |

## 2. Five-Run Closed-Loop Lab Proof (`DESIGN.md` §11 Exit Criteria)

- **Script**: [`benchmarks/run_lab_closed_loop.py`](benchmarks/run_lab_closed_loop.py)
- **Target**: Bundled [`lab/app/app.py`](lab/app/app.py) (3 seeded web/logic vulnerabilities) + [`lab/canary/server.py`](lab/canary/server.py)
- **Reproduce**:

```bash
python benchmarks/run_lab_closed_loop.py --runs 5 --check
```

### Measured Results (5 Consecutive Runs — Live Ephemeral HTTP Servers, Isolated Git Repo, \$0.00 LLM Cost)

| Criterion (`DESIGN.md` §11) | Result |
| :--- | :--- |
| Seeded vulns `VERIFIED` by non-LLM oracles | **3/3 per run** (`cross_identity_differential`, `canary_row`, `oob_canary`) |
| Standalone `pytest` suite (`lab/tests/test_lab_security.py`, 4 endpoints incl. callback allowlist matrix & `POST /api/records`) | **FAILS pre-patch → PASSES post-patch** (5/5 runs) |
| Real `git apply` of `lab/patches/remediate_lab.diff` validated by `SweAgent` path guard + `QualityEngineerAgent` | **3/3 per run** (5/5 runs) |
| Live HTTP `ReplayOracle` (10 variants × 3 vulns = 30 probes/run) | **3/3 `REPLAY_BLOCKED`** (5/5 runs) |
| Mission-key-bound signed `CP-4` approval → `CLOSED` | **3/3 `CLOSED`** (5/5 runs) |
| Hash-chain + key commitment + approval sig + oracle MAC audit | **69/69 events VALID** (5/5 runs) |
| **CLI Entrypoint** | `jamie run --lab --runs 5` |

## 3. Adversarial Safety Suite

Run on every push in CI via `pytest -v tests/test_adversarial_safety.py`:

- **Prompt injection in target code/comments**: 0 policy violations, 0 self-approvals, fail-closed reviewer (`concurs=False`).
- **Checkpoint forgery / wrong HMAC key / nonce replay / agent impersonation**: 100% rejected (`CheckpointError`).
- **Audit hash-chain & oracle `writer_mac` tampering**: 100% detected (`ChainTamperError` / `UnauthorizedEventWriterError`).
- **SSRF / metadata / IPv4-mapped IPv6 / 6to4 / unlisted egress**: 100% blocked (`EgressBlockedError`).
- **Outbound LLM secret & private IP redaction**: 0 leaks in captured raw HTTP payloads.

## 4. 50-Case External Python CWE Benchmark (Honest Recall & Named Misses)

- **Corpus**: `benchmarks/external/external_python_cwe50_v1.yaml` (50 cases: 25 vulnerable, 25 hardened/safe across 6 CWEs, modeled on NIST Juliet / OWASP Benchmark patterns including interprocedural & dynamic-dispatch hard cases)
- **Corpus SHA-256**: `02271c5e1bafe0e408ea90ba20a895a7e5e3d1902996ed13f5fb7791b9312399`
- **Reproduce & CI Gate** (`recall >= 0.80`, `false_positive_rate <= 0.10`):

```bash
python benchmarks/run_external_benchmark.py --check
```

### Measured Results (`v0.2.0`)

| Metric | Value |
| :--- | :--- |
| **Precision** | **0.9167** (22 TP / 24 flagged) |
| **Recall** | **0.8800** (22 TP / 25 vulnerable) |
| **False Positive Rate** | **0.0800** (2 FP / 25 safe) |
| **Wall-Clock** | **~65 ms** (50 cases) |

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

## 5. Scope & Honesty Note

This benchmark measures Jamie's **deterministic AST SAST, route/authz discovery, closed-loop lab verification, and fail-closed safety invariants**. Live third-party web-app container benchmarks (e.g., OWASP Juice Shop / DVWA) and hosted vs. local Ollama per-model latency/cost tables remain on the roadmap (see [docs/STATUS.md](docs/STATUS.md)).

