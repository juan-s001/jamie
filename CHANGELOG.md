# Changelog

All notable changes to Jamie are documented in this file.

## [0.3.0] — 2027-01-01

### Phase A — A-Grade Spine Hardening
- **Modular Stage Decomposition & Permanent `CC < 20` Gate**: Decomposed `runner.py` (`resume_mission` CC 73 → `src/jamie/runtime/stages/`) and refactored complexity hotspots across `ast_sast.py`, `state_machine.py`, `blackboard.py`, `purpleguard.py`, and `mcp/server.py` down to **0 functions with CC ≥ 20** (enforced by `tests/test_v030_code_quality_gate.py`).
- **Cryptographic Per-Finding Verifier Attestation**: Added `JAMIE_VERIFY_NONCE` challenge-response attestation (`JAMIE_VERIFIED:<finding_id>:<nonce>`) and SHA-256 verifier script provenance inside MAC-signed `ORACLE_PASSED` events.
- **Cross-Function Sink-Move Replay Guard & Honest `verification_level`**: Moving a vulnerable sink into a newly added helper function now fails replay; verdicts explicitly separate `oracle_verified`, `command_attested`, and `architectural_risk`.
- **CI Quality Gates**: Added dev-only `mypy` (0 errors across 71 files), `pytest-cov` (`--cov-fail-under=70`, ~88% measured), and `pip-audit` while keeping core runtime deps strictly at **2** (`pydantic`, `PyYAML`).

### Phase B — Proactive White-Box AI-vs-AI Swarm (5 Pillars)
- **Multi-Language White-Box Security Context Graph** (`src/jamie/graph/context_graph.py`): Python (full AST), JS/TS, Go, Java, Rust, C/C++, and IaC amplifiers with bounded multi-file slice extraction.
- **Pluggable YAML Attack-Chain Playbooks & Invariants** (`configs/chains/*.yaml`, `src/jamie/proactive/chains.py`): 5 built-in playbooks + user-extensible `--chains-dir` + architectural invariant assertions (`jamie chains list|validate`).
- **Multi-Model Red-vs-Skeptic Arena** (`src/jamie/proactive/arena.py`): Plug-and-play model profiles (Nemotron, Claude, Gemini, GPT, Qwen, Ollama) with deterministic `file:line` hop validation before Skeptic falsification and honest `architectural_risk` tagging.
- **Proactive CVE Reachability** (`src/jamie/proactive/cve.py`): Multi-ecosystem manifest parser (`requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`), offline-first `--osv-dir` + opt-in `--osv-online` (`HTTPSConnection("api.osv.dev")`), classifying `REACHABLE` / `IMPORTED` / `LOCKFILE_ONLY`.
- **Hunt & Incremental Watch Mode** (`jamie hunt`, `jamie watch --state-db`, `.github/workflows/proactive-watch.example.yml`): SQLite fingerprint delta tracking and hard `$` budget caps.

## [0.2.1] — 2027-01-01

- **Relative RoE Windows Everywhere**: Replaced all hardcoded calendar `window_utc` dates across test fixtures and `benchmarks/run_lab_closed_loop.py` with relative `datetime.now(UTC) ± timedelta(...)` windows so tests and lab proofs never rot on calendar boundaries.
- **Per-Finding Parameterized `--verify-cmd`**: `jamie resume --verify-cmd` now injects `JAMIE_FINDING_ID`, `JAMIE_FINDING_CWE`, `JAMIE_FINDING_FILE`, `JAMIE_FINDING_LINE`, `JAMIE_FINDING_SINK`, and `JAMIE_FINDING_FUNCTION` env vars plus `{finding_id}`, `{cwe}`, `{file}`, `{line}`, `{sink}`, `{function}` placeholders, and rejects vacuous bare no-op commands (`true`, `:`).
- **Substantive Diff Guard**: Added `git_file_has_substantive_diff()` so comment-only and whitespace-only edits are rejected before `PATCH_CANDIDATE` (and reworded patch summaries so they never imply verification prior to `ReplayOracle`).
- **Function-Scoped Replay Precision**: Recorded enclosing `function_name` on AST SAST findings and scoped `_finding_still_present_in_repo()` by `(file_path, cwe, sink_symbol, function_name)` so fixing 1 of N same-sink sites in a file closes exactly that 1 finding.
- **Honest Benchmark Framing**: Relabeled the 20-case in-repo corpus as a deterministic regression suite, elevated the 50-case corpus (`0.9167` precision, `0.8800` recall, `0.0800` FPR, named misses) as the headline metric in `BENCHMARK.md`, and clarified that the checked-in lab diff proves the oracle/gate machinery while autonomous patching is the optional `jamie resume --models` path.

## [0.2.0] — 2026-12-31

- **Daily DevSecOps CLI & Lab Entrypoint**: Added zero-config `jamie scan [target] [--format text|json|sarif] [--fail-on high] [--sast-backend builtin|purpleguard]` and `jamie run --lab` (running the 4-endpoint allowlist lab with real `git apply` of `lab/patches/remediate_lab.diff` and standalone `pytest` suite `lab/tests/test_lab_security.py` — zero `str.replace()` harness patching).
- **Pure-Stdlib Inbound MCP Server (`jamie mcp`)**: Added JSON-RPC 2.0 over stdio exposing `jamie_scan`, `jamie_run_lab`, `jamie_status`, `jamie_audit_verify`, and `jamie_report` to Claude Code and Cursor while keeping the strict 2-dependency runtime cap (`pydantic`, `PyYAML`).
- **Dogfooded Composite GitHub Action**: Added `.github/actions/jamie-scan/action.yml` and `.github/workflows/self-action.yml` dogfooding Jamie on its own `src/` on every push.
- **Optional LLM Worktree Patcher**: Added path-guarded `jamie resume --models` (`SweAgent` enforces `validate_patch_candidate_paths` BEFORE touching disk, followed by real `git diff`, quality gates, and `ReplayOracle`).
- **Optional Sibling Adapters**: Added pure-stdlib `PurpleGuardAdapter` (`--sast-backend purpleguard`) and `DoorkeeperClient` with fail-closed fallback to built-in AST SAST and `EgressGuard`.
- **50-Case External Python CWE Benchmark**: Added `benchmarks/external/external_python_cwe50_v1.yaml` and `benchmarks/run_external_benchmark.py --check` (`0.9167` precision, `0.8800` recall, `0.0800` FP rate, with explicit named interprocedural/dynamic-dispatch misses in `BENCHMARK.md` §4).
- **Distribution & Multi-OS Reliability**: Added RoE window warnings (`jamie doctor --roe`, `jamie roe sign --window-days 90`), crash-resume chaos & SARIF 2.1.0 schema tests, hardened multi-stage non-root `Dockerfile` + GHCR workflow (`.github/workflows/docker.yml`), `pipx` clean-room smoke test in `publish.yml`, and `windows-latest` Python 3.12 in the CI matrix.

## [0.1.8] — 2026-12-31

- Renamed PyPI distribution to `jamie-swarm` (keeping the `jamie` CLI entrypoint and `jamie` Python package unchanged) and bundled default YAML configs inside the wheel so `pipx install jamie-swarm && jamie demo` works cleanly outside the repo tree.
- Added SHA-pinned `.github/workflows/publish.yml` with clean-room wheel smoke tests and PyPI Trusted Publishing (OIDC).

## [0.1.7] — 2026-12-31

- Extended `configs/roe.lab.yaml` window through `2027-12-31T23:59:59Z` and added an active-window regression check.
- Removed blanket wildcard `["*"]` ignores from `purpleguard.toml` (0 findings on full repo self-scan).
- Added the 3-layer stack narrative (**PurpleGuard → Jamie → Doorkeeper**) in `README.md` and `docs/DECISIONS.md`.
- Seeded 3 real web/logic vulnerabilities in `lab/app/app.py` (`CWE-639` IDOR, `CWE-862` canary_row missing auth, `CWE-918` loopback OOB callback) and shipped a reproducible 5-run closed-loop lab proof (`benchmarks/run_lab_closed_loop.py`) exercising all 3 non-LLM predicates, fail-pre/pass-post tests, real git diff path guard, 30 live HTTP replay probes/run, signed `CP-4` approvals, and 68/68 MAC-verified audit events.
- Upgraded CI to `actions/setup-python` v7.1.0 (Node 24 native, zero warnings), added `macos-latest` to the matrix, and gated the 5-run closed-loop lab proof on every push.

## [0.1.6] — 2026-12-31

- Canonical verbatim Apache-2.0 `LICENSE` text (GitHub SPDX verified as `Apache-2.0`), `pyproject.toml` classifiers, `docs/STATUS.md`, `CHANGELOG.md`, and `README.md` positioning/comparison.
- Dedicated adversarial safety test suite (`tests/test_adversarial_safety.py`) linked from `SECURITY.md`.
- Zero-config `jamie demo` command + "Try it in 5 Minutes" README block.
- Frozen 20-case CWE benchmark corpus (`benchmarks/frozen_cwe_corpus_v1.yaml`), `BENCHMARK.md`, and Python 3.12 + 3.13 CI matrix.

## [0.1.5] — 2026-12-31

- Bound signed CLI approvals to a non-secret `hmac_key_commitment` in `MISSION_CREATED` (rejecting wrong keys like `JAMIE_ROE_KEY=wrong`) and verified approval signatures in `jamie audit verify`.
- Removed all stub/no-op oracles from `jamie resume`; verification, patching, replay, and Tier 3 containment now fail closed without real evidence (`--verify-cmd`, real `git diff`, real AST/test re-scan, `DRY_RUN` without executor).
- Recognized `os.path.basename()`, `secure_filename()`, and `Path(...).name` for `CWE-22` sanitization; expanded missing-auth route scanning to all non-public routes.
- Added explicit current-scope note to `README.md`.

## [0.1.4] — 2026-12-25

- Derived durable per-mission oracle MAC keys from the mission HMAC key and persisted `writer_mac` in SQLite for `jamie audit verify --hmac-key-env`.
- Made HMAC-signed approvals default-on for all live missions and CLI `checkpoints resolve`.
- Added `jamie resume`, expanded `CWE-22` coverage (5/5 forms), suppressed `shlex.quote` + `shell=True` false positive, and added `--telemetry-corpus`.

## [0.1.3] — 2026-12-25

- Made advisory reviewer fail closed (strict JSON `{"concurs": true}`), switched reviewer default profile to `code_precision`, added source snippet context, and surfaced verdicts in `CP-4` and reports.
- Added default per-mission oracle MAC signing on live runs and clean JSON CLI errors.
- Externalized Blue Team telemetry corpus to `configs/telemetry_corpus.yaml` and added initial `CWE-22` AST SAST.

## [0.1.2] — 2026-12-25

- Fail-closed RoE signing, active UTC window, and `repo_in_scope` enforcement + `jamie roe sign`.
- Canonical oracle writer allowlist, reserved agent-role blocking on human actors, pure-stdlib AST SAST (CWE-89/78/94/502), expanded secret + private IP/host redaction, and per-role multi-model routing.

## [0.1.1] — 2026-12-24

- Hardened state machine transition proofs, single-use playbook-hash-bound CP-5 approvals, persisted TTL rollback, real git-diff SWE path guard, expanded secret redactor, 10-variant ReplayOracle, and runnable `jamie run`.

## [0.1.0] — 2026-12-23

- Initial release of Jamie's deterministic orchestrator, SHA-256 hash-chained SQLite WAL Blackboard, 10 core agent configs, sandbox broker, oracles, and CLI.
