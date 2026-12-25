"""Regression tests for Commit 5: CP-2 POST/non-read-only verb enforcement and expanded replay variants."""

from __future__ import annotations

from pathlib import Path

from jamie.core.schemas import Hypothesis, OracleContract, OraclePredicate
from jamie.oracles.predicates import PredicateVerdict
from jamie.oracles.runner import ReplayOracle, deterministic_variants
from jamie.policy.gateway import classify_cp2_intrusive
from jamie.policy.roe import load_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_cp2_classifies_post_as_intrusive_even_when_mutates_state_false() -> None:
    roe = load_roe(REPO_ROOT / "configs" / "roe.lab.yaml")
    hyp_post = Hypothesis(
        finding_id="f-post",
        endpoint="/api/records/1",
        http_method="POST",
        attack_plan="Send POST request",
        oracle_contract=OracleContract(predicate=OraclePredicate.CANARY_ROW),
        mutates_state=False,
    )
    intrusive, reason = classify_cp2_intrusive(hyp_post, roe)
    assert intrusive is True
    assert "POST" in reason

    hyp_get = Hypothesis(
        finding_id="f-get",
        endpoint="/api/records/1",
        http_method="GET",
        attack_plan="Read-only GET check",
        oracle_contract=OracleContract(predicate=OraclePredicate.CANARY_ROW),
        mutates_state=False,
    )
    intrusive_get, _ = classify_cp2_intrusive(hyp_get, roe)
    assert intrusive_get is False


def test_replay_oracle_tests_encoding_and_path_normalization_variants() -> None:
    labels = {label for label, _ in deterministic_variants("/api/records/1")}
    assert {"url_encoded", "double_url_encoded", "double_slash", "dot_segment", "unicode_escaped"} <= labels

    res = ReplayOracle().verify_fix(
        base_input="/api/records/1",
        probe_fn=lambda inp: PredicateVerdict(
            predicate_type="cross_identity_differential",
            verified=("//" in inp),
            detail=inp,
        ),
    )
    assert res.patch_holds is False
    assert res.failed_variant == "double_slash"
