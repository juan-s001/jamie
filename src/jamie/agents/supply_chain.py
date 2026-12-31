"""Opt-in Supply Chain Engineer: SBOM generation and CI workflow SHA-pinning checks."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from jamie.agents.phase1 import BaseSpecialistAgent
from jamie.core.blackboard import Blackboard
from jamie.core.schemas import StrictModel
from jamie.policy.gateway import PolicyEngine

_SHA_PIN_RE = re.compile(r"uses:\s*[^@\s]+@[0-9a-f]{40}\b")
_USES_RE = re.compile(r"^\s*-?\s*uses:\s*(\S+)")


class SupplyChainFinding(StrictModel):
    rule_id: str
    file_path: str
    line_number: int
    message: str


class MinimalSbom(StrictModel):
    bom_format: str = "CycloneDX-minimal"
    spec_version: str = "1.5"
    project_name: str
    dependencies: list[str]


class SupplyChainEngineerAgent(BaseSpecialistAgent):
    """Opt-in specialist auditing GitHub Actions SHA pinning and generating minimal SBOMs."""

    def __init__(self, *, mission_id: str, blackboard: Blackboard, policy: PolicyEngine) -> None:
        super().__init__(
            agent_id="supply_chain_engineer",
            mission_id=mission_id,
            blackboard=blackboard,
            policy=policy,
            advisory_only=False,
        )

    def generate_sbom(self, pyproject_path: Path) -> MinimalSbom:
        self._authorize("repo.read_file")
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        proj = data.get("project", {})
        return MinimalSbom(
            project_name=str(proj.get("name", "unknown")),
            dependencies=[str(d) for d in proj.get("dependencies", [])],
        )

    def audit_workflows(self, repo_root: Path) -> list[SupplyChainFinding]:
        self._authorize("scanner.sca")
        findings: list[SupplyChainFinding] = []
        wf_dir = repo_root / ".github" / "workflows"
        if not wf_dir.is_dir():
            return findings
        for wf in sorted(wf_dir.glob("*.y*ml")):
            rel = wf.relative_to(repo_root).as_posix()
            for idx, line in enumerate(wf.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                m = _USES_RE.match(line)
                if m and not m.group(1).strip().startswith("./") and not _SHA_PIN_RE.search(line):
                    findings.append(
                        SupplyChainFinding(
                            rule_id="SC-GHA-001",
                            file_path=rel,
                            line_number=idx,
                            message=f"GitHub Action {m.group(1)!r} is not pinned to a full 40-char commit SHA.",
                        )
                    )
        return findings
