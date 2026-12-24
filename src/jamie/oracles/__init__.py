"""Deterministic verification oracles and diff-scoped stdlib AST mutation testing."""

from jamie.oracles.mutation import Mutant, MutationReport, generate_ast_mutants, run_mutation_check
from jamie.oracles.predicates import (
    PredicateVerdict,
    evaluate_canary_row,
    evaluate_cross_identity_differential,
    evaluate_oob_canary,
)
from jamie.oracles.runner import ReplayOracle, ReplayResult, TestOracle, TestOracleResult, VerificationOracle

__all__ = [
    "Mutant",
    "MutationReport",
    "PredicateVerdict",
    "ReplayOracle",
    "ReplayResult",
    "TestOracle",
    "TestOracleResult",
    "VerificationOracle",
    "evaluate_canary_row",
    "evaluate_cross_identity_differential",
    "evaluate_oob_canary",
    "generate_ast_mutants",
    "run_mutation_check",
]
