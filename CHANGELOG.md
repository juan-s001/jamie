# Changelog

All notable changes to Jamie are documented in this file.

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
