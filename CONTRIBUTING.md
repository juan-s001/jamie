# Contributing to Jamie

Thanks for your interest in contributing to **Jamie**!

## Development Setup

Jamie requires **Python 3.12+**.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Principles

- **Stdlib-first**: Keep core runtime dependencies in `pyproject.toml` strictly minimal (`pydantic` and `PyYAML`).
- **Deterministic gates**: Non-LLM state machines, policy checks, and verification oracles should stay deterministic and unit-tested.
- **No AGPL/GPL code copying**: External tools with incompatible licenses must remain behind clean process or HTTP boundaries.
- **Authorized use**: Do not add real-world exploit payloads or target-specific offensive scripts.

## Before Opening a Pull Request

1. Run the test suite:
   ```bash
   pytest -v
   ```
2. Run a security scan (e.g., PurpleGuard) to verify no SAST, secret, IaC, or SCA issues were introduced.
3. Keep commits small, focused, and clearly described.

## License

By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
