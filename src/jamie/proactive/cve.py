"""Proactive multi-ecosystem CVE reachability engine (offline-first OSV JSON + opt-in online query).

Parses Python (`requirements*.txt`, `pyproject.toml`), JS/TS (`package.json`), Go (`go.mod`),
and Rust (`Cargo.toml`), matches advisories against an offline `--osv-dir` (or explicit opt-in
`--osv-online` query to `api.osv.dev`), and classifies each match as `REACHABLE`, `IMPORTED`,
or `LOCKFILE_ONLY` using the White-Box Security Context Graph.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from jamie.core.schemas import StrictModel
from jamie.graph.context_graph import SecurityContextGraph

_OSV_ECOSYSTEM_BY_SOURCE: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "cargo": "crates.io",
}


class DependencySpec(StrictModel):
    ecosystem: str  # "pypi" | "npm" | "go" | "cargo"
    name: str
    version: str = ""
    source_file: str


class OsvAdvisory(StrictModel):
    advisory_id: str
    ecosystem: str
    package_name: str
    summary: str = ""
    fixed_version: str = ""
    aliases: list[str] = []


class CveReachabilityFinding(StrictModel):
    advisory_id: str
    aliases: list[str] = []
    ecosystem: str
    package_name: str
    installed_version: str
    fixed_version: str
    reachability: str  # "REACHABLE" | "IMPORTED" | "LOCKFILE_ONLY"
    imported_in: list[str] = []
    exposed_entrypoints: list[str] = []
    summary: str = ""


def _parse_req_line(line: str, rel: str) -> DependencySpec | None:
    stripped = line.split("#", 1)[0].strip()
    if not stripped or stripped.startswith("-"):
        return None
    m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=)?\s*([A-Za-z0-9_.\-+]*)", stripped)
    if not m:
        return None
    return DependencySpec(ecosystem="pypi", name=m.group(1).lower(), version=m.group(2), source_file=rel)


def _parse_pyproject(path: Path, rel: str) -> list[DependencySpec]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError):
        return []
    raw_deps = data.get("project", {}).get("dependencies", [])
    specs: list[DependencySpec] = []
    for item in raw_deps if isinstance(raw_deps, list) else []:
        dep = _parse_req_line(str(item), rel)
        if dep is not None:
            specs.append(dep)
    return specs


def _parse_package_json(path: Path, rel: str) -> list[DependencySpec]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    deps = data.get("dependencies", {}) if isinstance(data, dict) else {}
    return [
        DependencySpec(ecosystem="npm", name=str(name).lower(), version=str(ver).lstrip("^~"), source_file=rel)
        for name, ver in (deps.items() if isinstance(deps, dict) else [])
    ]


def _parse_go_mod(path: Path, rel: str) -> list[DependencySpec]:
    specs: list[DependencySpec] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^\s*(?:require\s+)?([a-zA-Z0-9_./\-]+)\s+(v[0-9][^\s]*)", line)
        if m:
            specs.append(DependencySpec(ecosystem="go", name=m.group(1).lower(), version=m.group(2), source_file=rel))
    return specs


def _parse_cargo_toml(path: Path, rel: str) -> list[DependencySpec]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError):
        return []
    deps = data.get("dependencies", {})
    specs: list[DependencySpec] = []
    if isinstance(deps, dict):
        for name, val in deps.items():
            ver = val if isinstance(val, str) else (str(val.get("version", "")) if isinstance(val, dict) else "")
            specs.append(DependencySpec(ecosystem="cargo", name=str(name).lower(), version=ver, source_file=rel))
    return specs


def discover_dependencies(repo_root: Path) -> list[DependencySpec]:
    """Parse Python, JS/TS, Go, and Rust dependency manifests under `repo_root`."""
    resolved = repo_root.resolve()
    if not resolved.exists():
        return []
    specs: list[DependencySpec] = []
    for path in sorted(resolved.rglob("*")):
        if not path.is_file() or any(p in (".git", ".venv", "node_modules") for p in path.parts):
            continue
        rel = path.relative_to(resolved).as_posix()
        name = path.name.lower()
        if name.startswith("requirements") and name.endswith(".txt"):
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                dep = _parse_req_line(line, rel)
                if dep is not None:
                    specs.append(dep)
        elif name == "pyproject.toml":
            specs.extend(_parse_pyproject(path, rel))
        elif name == "package.json":
            specs.extend(_parse_package_json(path, rel))
        elif name == "go.mod":
            specs.extend(_parse_go_mod(path, rel))
        elif name == "cargo.toml":
            specs.extend(_parse_cargo_toml(path, rel))
    return specs


def load_osv_advisories(osv_dir: Path) -> list[OsvAdvisory]:
    """Load local OSV JSON advisories from `osv_dir` (offline-first)."""
    if not osv_dir.is_dir():
        raise FileNotFoundError(f"OSV advisory directory does not exist: {osv_dir}")
    out: list[OsvAdvisory] = []
    for jf in sorted(osv_dir.rglob("*.json")):
        try:
            doc = json.loads(jf.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(doc, dict):
            continue
        adv_id = str(doc.get("id") or jf.stem)
        summary = str(doc.get("summary") or "")
        aliases = [str(a) for a in doc.get("aliases", []) if isinstance(a, str)]
        for aff in doc.get("affected", []) if isinstance(doc.get("affected"), list) else []:
            pkg = aff.get("package", {}) if isinstance(aff, dict) else {}
            eco = str(pkg.get("ecosystem") or "").lower()
            pkg_name = str(pkg.get("name") or "").lower()
            if not pkg_name:
                continue
            if eco == "crates.io":
                eco = "cargo"
            out.append(
                OsvAdvisory(
                    advisory_id=adv_id,
                    ecosystem=eco or "pypi",
                    package_name=pkg_name,
                    summary=summary,
                    aliases=aliases,
                )
            )
    return out


def _query_osv_online(dep: DependencySpec, *, timeout_s: int = 5) -> list[OsvAdvisory]:
    import http.client

    eco = _OSV_ECOSYSTEM_BY_SOURCE.get(dep.ecosystem)
    if not eco or not dep.version:
        return []
    body = json.dumps({"package": {"name": dep.name, "ecosystem": eco}, "version": dep.version}).encode("utf-8")
    conn = http.client.HTTPSConnection("api.osv.dev", 443, timeout=timeout_s)
    try:
        conn.request("POST", "/v1/query", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        if resp.status != 200:
            return []
        data: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
    except (http.client.HTTPException, TimeoutError, json.JSONDecodeError, OSError):
        return []
    finally:
        conn.close()
    vulns = data.get("vulns", [])
    return [
        OsvAdvisory(
            advisory_id=str(v.get("id") or "OSV-UNKNOWN"),
            ecosystem=dep.ecosystem,
            package_name=dep.name,
            summary=str(v.get("summary") or ""),
            aliases=[str(a) for a in v.get("aliases", []) if isinstance(a, str)],
        )
        for v in (vulns if isinstance(vulns, list) else [])
        if isinstance(v, dict)
    ]


def _classify_reachability(dep: DependencySpec, graph: SecurityContextGraph) -> tuple[str, list[str], list[str]]:
    norm = dep.name.replace("-", "_").lower()
    ep_files = {ep.file_path: f"{ep.http_method} {ep.route_path or ep.name}" for ep in graph.entrypoints}
    imported_files = sorted(
        {
            imp.file_path
            for imp in graph.imports
            if norm in imp.module.replace("-", "_").lower()
            or imp.module.replace("-", "_").lower().endswith(norm)
        }
    )
    if not imported_files:
        return "LOCKFILE_ONLY", [], []
    exposed = sorted({ep_files[f] for f in imported_files if f in ep_files})
    if exposed:
        return "REACHABLE", imported_files, exposed
    return "IMPORTED", imported_files, []


def analyze_cve_reachability(
    repo_root: Path,
    graph: SecurityContextGraph,
    *,
    osv_dir: Path | None = None,
    osv_online: bool = False,
) -> list[CveReachabilityFinding]:
    """Match repo dependencies against OSV advisories and classify reachability via the Context Graph."""
    deps = discover_dependencies(repo_root)
    advisories: list[OsvAdvisory] = load_osv_advisories(osv_dir) if osv_dir is not None else []
    adv_by_key: dict[tuple[str, str], list[OsvAdvisory]] = {}
    for adv in advisories:
        adv_by_key.setdefault((adv.ecosystem, adv.package_name.replace("-", "_")), []).append(adv)

    findings: list[CveReachabilityFinding] = []
    for dep in deps:
        key = (dep.ecosystem, dep.name.replace("-", "_"))
        matched = list(adv_by_key.get(key, []))
        if osv_online:
            matched.extend(_query_osv_online(dep))
        if not matched:
            continue
        level, imp_files, exposed = _classify_reachability(dep, graph)
        for adv in matched:
            findings.append(
                CveReachabilityFinding(
                    advisory_id=adv.advisory_id,
                    aliases=adv.aliases,
                    ecosystem=dep.ecosystem,
                    package_name=dep.name,
                    installed_version=dep.version,
                    fixed_version=adv.fixed_version,
                    reachability=level,
                    imported_in=imp_files,
                    exposed_entrypoints=exposed,
                    summary=adv.summary,
                )
            )
    rank = {"REACHABLE": 0, "IMPORTED": 1, "LOCKFILE_ONLY": 2}
    return sorted(findings, key=lambda f: (rank.get(f.reachability, 9), f.advisory_id))
