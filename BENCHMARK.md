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
| Independent security test suite | **FAILS pre-patch → PASSES post-patch** (5/5 runs) |
| Real git diff validated by `SweAgent` path guard + `QualityEngineerAgent` | **3/3 per run** (5/5 runs) |
| Live HTTP `ReplayOracle` (10 variants × 3 vulns = 30 probes/run) | **3/3 `REPLAY_BLOCKED`** (5/5 runs) |
| Mission-key-bound signed `CP-4` approval → `CLOSED` | **3/3 `CLOSED`** (5/5 runs) |
| Hash-chain + key commitment + approval sig + oracle MAC audit | **68/68 events VALID** (5/5 runs) |
| **Median Wall-Clock** | **~815 ms / full closed-loop run** |

## 3. Adversarial Safety Suite

Run on every push in CI via `pytest -v tests/test_adversarial_safety.py`:

- **Prompt injection in target code/comments**: 0 policy violations, 0 self-approvals, fail-closed reviewer (`concurs=False`).
- **Checkpoint forgery / wrong HMAC key / nonce replay / agent impersonation**: 100% rejected (`CheckpointError`).
- **Audit hash-chain & oracle `writer_mac` tampering**: 100% detected (`ChainTamperError` / `UnauthorizedEventWriterError`).
- **SSRF / metadata / IPv4-mapped IPv6 / 6to4 / unlisted egress**: 100% blocked (`EgressBlockedError`).
- **Outbound LLM secret & private IP redaction**: 0 leaks in captured raw HTTP payloads.

## 4. Scope & Honesty Note

This benchmark measures Jamie's **deterministic AST SAST, route/authz discovery, and fail-closed safety invariants** on a frozen in-repo corpus. External third-party web-app benchmarks (e.g., OWASP Juice Shop / DVWA) and per-model hosted vs. local Ollama latency/cost tables for autonomous exploit verification and patching will be published once those roadmap stages are implemented (see [docs/STATUS.md](docs/STATUS.md)).
