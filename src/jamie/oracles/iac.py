"""Deterministic stdlib IaC Oracle for Dockerfiles, Kubernetes YAML, and Terraform files."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from jamie.core.schemas import StrictModel


class IaCFinding(StrictModel):
    rule_id: str
    severity: str  # critical | high | medium | low
    file_path: str
    line_number: int = 1
    message: str


class IaCOracleResult(StrictModel):
    passed: bool
    findings: list[IaCFinding]


class IaCOracle:
    """Deterministic zero-dependency IaC policy checker for Dockerfile, K8s YAML, and Terraform."""

    def scan_directory(self, root: Path, *, fail_on_high: bool = True) -> IaCOracleResult:
        findings: list[IaCFinding] = []
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            name = path.name
            if name == "Dockerfile" or name.startswith("Dockerfile."):
                findings.extend(self._scan_dockerfile(path, rel))
            elif path.suffix in (".yaml", ".yml"):
                findings.extend(self._scan_k8s_yaml(path, rel))
            elif path.suffix == ".tf":
                findings.extend(self._scan_terraform(path, rel))

        blocking = [f for f in findings if f.severity in ("critical", "high")] if fail_on_high else findings
        return IaCOracleResult(passed=len(blocking) == 0, findings=findings)

    def _scan_dockerfile(self, path: Path, rel: str) -> list[IaCFinding]:
        findings: list[IaCFinding] = []
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        has_user = False
        for idx, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            upper = stripped.upper()
            if upper.startswith("FROM "):
                image = stripped.split()[1]
                if "@sha256:" not in image and (":" not in image or image.endswith(":latest")):
                    findings.append(
                        IaCFinding(
                            rule_id="IAC-DOCKER-001",
                            severity="high",
                            file_path=rel,
                            line_number=idx,
                            message=f"Base image {image!r} is not pinned to a specific version or digest.",
                        )
                    )
            elif upper.startswith("USER "):
                user_val = stripped.split()[1].lower()
                if user_val not in ("root", "0", "0:0"):
                    has_user = True
            elif upper.startswith("ADD ") and ("http://" in stripped or "https://" in stripped):
                findings.append(
                    IaCFinding(
                        rule_id="IAC-DOCKER-003",
                        severity="medium",
                        file_path=rel,
                        line_number=idx,
                        message="Avoid ADD with remote URLs; fetch and verify checksums explicitly.",
                    )
                )
        if not has_user:
            findings.append(
                IaCFinding(
                    rule_id="IAC-DOCKER-002",
                    severity="high",
                    file_path=rel,
                    line_number=1,
                    message="Dockerfile does not specify a non-root USER.",
                )
            )
        return findings

    def _scan_k8s_yaml(self, path: Path, rel: str) -> list[IaCFinding]:
        findings: list[IaCFinding] = []
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8", errors="replace")))
        except yaml.YAMLError:
            return findings
        for doc in docs:
            if not isinstance(doc, dict) or "apiVersion" not in doc or "kind" not in doc:
                continue
            containers = self._extract_k8s_containers(doc)
            for c in containers:
                sec = c.get("securityContext") or {}
                if sec.get("privileged") is True:
                    findings.append(
                        IaCFinding(
                            rule_id="IAC-K8S-001",
                            severity="critical",
                            file_path=rel,
                            line_number=1,
                            message=f"Container {c.get('name', '?')!r} runs with privileged=true.",
                        )
                    )
                if sec.get("runAsNonRoot") is False:
                    findings.append(
                        IaCFinding(
                            rule_id="IAC-K8S-002",
                            severity="high",
                            file_path=rel,
                            line_number=1,
                            message=f"Container {c.get('name', '?')!r} sets runAsNonRoot=false.",
                        )
                    )
        return findings

    def _extract_k8s_containers(self, doc: dict[str, Any]) -> list[dict[str, Any]]:
        spec = doc.get("spec")
        if not isinstance(spec, dict):
            return []
        pod_spec = spec.get("template", {}).get("spec", spec) if isinstance(spec.get("template"), dict) else spec
        if not isinstance(pod_spec, dict):
            return []
        containers = pod_spec.get("containers") or []
        return [c for c in containers if isinstance(c, dict)]

    def _scan_terraform(self, path: Path, rel: str) -> list[IaCFinding]:
        findings: list[IaCFinding] = []
        for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            if re.search(r"0\.0\.0\.0/0", line) and "cidr" in line.lower():
                findings.append(
                    IaCFinding(
                        rule_id="IAC-TF-001",
                        severity="high",
                        file_path=rel,
                        line_number=idx,
                        message="Terraform CIDR block allows unrestricted 0.0.0.0/0 access.",
                    )
                )
        return findings
