"""Tests for verification predicates, diff-scoped AST mutation testing, and oracle runners."""

from __future__ import annotations

import importlib.util
import sys
import threading
from pathlib import Path
from typing import Any

from jamie.core.artifacts import ArtifactStore
from jamie.core.blackboard import Blackboard
from jamie.models.redactor import Redactor, SecretsVault
from jamie.oracles.mutation import generate_ast_mutants, run_mutation_check
from jamie.oracles.predicates import (
    PredicateVerdict,
    evaluate_canary_row,
    evaluate_cross_identity_differential,
    evaluate_oob_canary,
)
from jamie.oracles.runner import ReplayOracle, TestOracle, VerificationOracle

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_canary_module() -> Any:
    path = REPO_ROOT / "lab" / "canary" / "server.py"
    spec = importlib.util.spec_from_file_location("oracle_test_canary", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_canary_row_and_cross_identity_differential_predicates(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "bb.db")
    vault = SecretsVault(mission_id="m-oracle", blackboard=bb)
    row_ref = vault.register("row_secret", "CANARY_DB_VALUE_991")
    rec_ref = vault.register("rec_secret", "OWNER_ONLY_TOKEN_772")

    hit = evaluate_canary_row("items: [CANARY_DB_VALUE_991]", canary_ref=row_ref, vault=vault)
    assert hit.verified is True
    assert "CANARY_DB_VALUE_991" not in hit.detail

    miss = evaluate_canary_row("items: [public_item]", canary_ref=row_ref, vault=vault)
    assert miss.verified is False

    leaked = evaluate_cross_identity_differential(
        baseline_status=200,
        baseline_body="data=OWNER_ONLY_TOKEN_772",
        probe_status=200,
        probe_body="data=OWNER_ONLY_TOKEN_772",
        canary_ref=rec_ref,
        vault=vault,
    )
    assert leaked.verified is True
    assert "OWNER_ONLY_TOKEN_772" not in leaked.detail

    blocked = evaluate_cross_identity_differential(
        baseline_status=200,
        baseline_body="data=OWNER_ONLY_TOKEN_772",
        probe_status=403,
        probe_body='{"error":"forbidden"}',
        canary_ref=rec_ref,
        vault=vault,
    )
    assert blocked.verified is False
    bb.close()


def test_oob_canary_predicate_against_local_listener() -> None:
    canary_mod = _load_canary_module()
    server, state = canary_mod.make_canary_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        before = evaluate_oob_canary(f"http://127.0.0.1:{port}", token="tok-abc")
        assert before.verified is False

        state.record("tok-abc")
        after = evaluate_oob_canary(f"http://127.0.0.1:{port}", token="tok-abc")
        assert after.verified is True
    finally:
        server.shutdown()
        server.server_close()


def test_diff_scoped_ast_mutation_testing(tmp_path: Path) -> None:
    src_file = tmp_path / "authz.py"
    src_file.write_text(
        "def can_access(user: str, owner: str, roles: list[str]) -> bool:\n"
        "    if user == owner and 'active' in roles:\n"
        "        return True\n"
        "    return False\n",
        encoding="utf-8",
    )

    scoped = generate_ast_mutants(src_file.read_text(encoding="utf-8"), changed_lines={2})
    assert len(scoped) >= 3
    assert all(m.lineno == 2 for m in scoped)

    mutant_path = tmp_path / "mutated_authz.py"

    def _run_unit_checks(mutated_code: str) -> bool:
        mutant_path.write_text(mutated_code, encoding="utf-8")
        spec = importlib.util.spec_from_file_location("mutated_authz", mutant_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = mod.can_access
        return (
            fn("alice", "alice", ["active"]) is True
            and fn("bob", "alice", ["active"]) is False
            and fn("alice", "alice", []) is False
        )

    report = run_mutation_check(src_file, _run_unit_checks, changed_lines={2, 3, 4}, max_mutants=25)
    assert report.total >= 5
    assert report.score == 1.0
    assert report.survived == 0


def test_verification_test_and_replay_oracles(tmp_path: Path) -> None:
    bb = Blackboard(tmp_path / "bb.db")
    store = ArtifactStore(tmp_path / "artifacts")
    redactor = Redactor(canary_values=["SECRET_CANARY_42"])

    v_oracle = VerificationOracle(mission_id="m1", blackboard=bb, artifacts=store, redactor=redactor)
    verdict = v_oracle.record_verdict(
        finding_id="f-1",
        verdict=PredicateVerdict(predicate_type="canary_row", verified=True, detail="hit"),
        raw_evidence="response contained SECRET_CANARY_42",
    )
    assert verdict.evidence_hash is not None
    stored_bytes = store.get_bytes(verdict.evidence_hash)
    assert b"SECRET_CANARY_42" not in stored_bytes
    assert b"{{ORACLE_CANARY_HIT}}" in stored_bytes

    t_oracle = TestOracle(artifacts=store, redactor=redactor)
    t_res = t_oracle.run_command([sys.executable, "-c", "print('ok')"], cwd=tmp_path)
    assert t_res.passed is True
    assert t_res.returncode == 0

    r_oracle = ReplayOracle()
    holds = r_oracle.verify_fix(
        base_input="sample",
        probe_fn=lambda inp: PredicateVerdict(predicate_type="canary_row", verified=False, detail=inp),
    )
    assert holds.patch_holds is True
    assert holds.variants_tested == 10

    fails = r_oracle.verify_fix(
        base_input="sample",
        probe_fn=lambda inp: PredicateVerdict(
            predicate_type="canary_row",
            verified=(inp == "SAMPLE"),
            detail=inp,
        ),
    )
    assert fails.patch_holds is False
    assert fails.failed_variant == "uppercase"
    bb.close()
