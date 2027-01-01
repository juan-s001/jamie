"""VerificationOracle, TestOracle, and ReplayOracle runners."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

from jamie.core.artifacts import ArtifactStore
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType, StrictModel
from jamie.models.redactor import Redactor
from jamie.oracles.mutation import MutationReport
from jamie.oracles.predicates import PredicateVerdict


class TestOracleResult(StrictModel):
    __test__ = False
    passed: bool
    returncode: int
    stdout_ref: str | None = None
    stderr_ref: str | None = None
    stdout_text: str = ""
    mutation: MutationReport | None = None


class ReplayResult(StrictModel):
    patch_holds: bool
    variants_tested: int
    failed_variant: str | None = None
    verdicts: list[PredicateVerdict]


class VerificationOracle:
    """Executes deterministic verification predicates and logs scrubbed evidence."""

    def __init__(
        self,
        *,
        mission_id: str,
        blackboard: Blackboard,
        artifacts: ArtifactStore,
        redactor: Redactor | None = None,
        oracle_secret: bytes | None = None,
    ) -> None:
        self._mission_id = mission_id
        self._bb = blackboard
        self._artifacts = artifacts
        self._redactor = redactor or Redactor()
        self._oracle_secret = oracle_secret

    def record_verdict(
        self,
        *,
        finding_id: str,
        verdict: PredicateVerdict,
        raw_evidence: str,
        expected_finding_ver: int | None = None,
    ) -> PredicateVerdict:
        from jamie.core.blackboard import compute_oracle_mac

        scrubbed = self._redactor.scrub_canaries(raw_evidence)
        evidence_hash = self._artifacts.put_bytes(scrubbed.encode("utf-8"))
        updated = verdict.model_copy(update={"evidence_hash": evidence_hash})
        ev_type = EventType.ORACLE_PASSED if updated.verified else EventType.ORACLE_FAILED
        payload = updated.model_dump(mode="json")
        mac = (
            compute_oracle_mac(
                self._oracle_secret,
                mission_id=self._mission_id,
                finding_id=finding_id,
                actor="oracle.verification",
                event_type=ev_type,
                payload=payload,
            )
            if self._oracle_secret is not None
            else None
        )
        self._bb.append_event(
            mission_id=self._mission_id,
            event_type=ev_type,
            actor="oracle.verification",
            payload=payload,
            finding_id=finding_id,
            expected_finding_ver=expected_finding_ver,
            writer_mac=mac,
        )
        return updated


class TestOracle:
    """Runs test suites via subprocess (shell=False) and captures scrubbed artifacts."""

    __test__ = False

    def __init__(
        self,
        *,
        artifacts: ArtifactStore,
        redactor: Redactor | None = None,
    ) -> None:
        self._artifacts = artifacts
        self._redactor = redactor or Redactor()

    def run_command(
        self,
        command: list[str],
        *,
        cwd: Path,
        timeout_s: int = 120,
        env: dict[str, str] | None = None,
    ) -> TestOracleResult:
        import os

        if not command:
            raise ValueError("Test command must not be empty")
        run_env = dict(os.environ)
        if env:
            run_env.update(env)
        proc = subprocess.run(
            command,
            cwd=str(cwd),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        scrubbed_out = self._redactor.scrub_canaries(proc.stdout)
        out_hash = self._artifacts.put_bytes(scrubbed_out.encode("utf-8"))
        err_hash = self._artifacts.put_bytes(self._redactor.scrub_canaries(proc.stderr).encode("utf-8"))
        return TestOracleResult(
            passed=proc.returncode == 0,
            returncode=proc.returncode,
            stdout_ref=out_hash,
            stderr_ref=err_hash,
            stdout_text=scrubbed_out,
        )


def deterministic_variants(base_input: str) -> list[tuple[str, str]]:
    """Generate deterministic non-destructive encoding and normalization variants for replay checks."""
    from urllib.parse import quote

    url_enc = quote(base_input, safe="")
    double_enc = quote(url_enc, safe="")
    double_slash = base_input.replace("/", "//") if "/" in base_input else f"//{base_input}"
    dot_segment = base_input.replace("/", "/./", 1) if "/" in base_input else f"./{base_input}"
    unicode_esc = "".join(f"\\u{ord(ch):04x}" if i == 0 else ch for i, ch in enumerate(base_input))
    return [
        ("original", base_input),
        ("trimmed", base_input.strip()),
        ("padded_whitespace", f" {base_input} "),
        ("uppercase", base_input.upper()),
        ("lowercase", base_input.lower()),
        ("url_encoded", url_enc),
        ("double_url_encoded", double_enc),
        ("double_slash", double_slash),
        ("dot_segment", dot_segment),
        ("unicode_escaped", unicode_esc),
    ]


class ReplayOracle:
    """Replays verification probes + deterministic variants against a patched target."""

    def verify_fix(
        self,
        *,
        base_input: str,
        probe_fn: Callable[[str], PredicateVerdict],
        extra_variant: str | None = None,
        blackboard: Blackboard | None = None,
        mission_id: str | None = None,
        finding_id: str | None = None,
        oracle_secret: bytes | None = None,
    ) -> ReplayResult:
        from jamie.core.blackboard import compute_oracle_mac

        variants = deterministic_variants(base_input)
        if extra_variant is not None:
            variants.append(("followup_variant", extra_variant))

        verdicts: list[PredicateVerdict] = []
        result: ReplayResult | None = None
        for label, value in variants:
            verdict = probe_fn(value)
            verdicts.append(verdict)
            if verdict.verified:
                result = ReplayResult(
                    patch_holds=False,
                    variants_tested=len(verdicts),
                    failed_variant=label,
                    verdicts=verdicts,
                )
                break

        if result is None:
            result = ReplayResult(
                patch_holds=True,
                variants_tested=len(verdicts),
                failed_variant=None,
                verdicts=verdicts,
            )

        if blackboard is not None and mission_id is not None and finding_id is not None:
            ev_type = EventType.ORACLE_PASSED if result.patch_holds else EventType.ORACLE_FAILED
            payload = {"kind": "replay", **result.model_dump(mode="json")}
            mac = (
                compute_oracle_mac(
                    oracle_secret,
                    mission_id=mission_id,
                    finding_id=finding_id,
                    actor="oracle.replay",
                    event_type=ev_type,
                    payload=payload,
                )
                if oracle_secret is not None
                else None
            )
            blackboard.append_event(
                mission_id=mission_id,
                actor="oracle.replay",
                event_type=ev_type,
                payload=payload,
                finding_id=finding_id,
                writer_mac=mac,
            )
        return result
