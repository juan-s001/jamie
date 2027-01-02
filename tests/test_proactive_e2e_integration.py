"""End-to-end integration tests for Jamie's 5 proactive white-box AI pillars."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from jamie.cli.main import main as cli_main
from jamie.graph.context_graph import build_security_context_graph
from jamie.models.redactor import Redactor
from jamie.models.router import CostRate, ModelProfile, ModelRouter, ModelsConfig
from jamie.proactive.arena import run_red_vs_skeptic_arena
from jamie.proactive.chains import (
    default_chains_dir,
    evaluate_chain_playbooks,
    load_chain_playbooks,
)


def _write_polyglot_repo(repo: Path, *, secret_value: str) -> None:
    """Create a synthetic multi-language repo with Python, JS, Go, Rust, IaC, and a planted secret."""
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "Dockerfile").write_text("FROM python:3.12-slim\nUSER root\nCMD ['python', 'app.py']\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (repo / "package.json").write_text(
        json.dumps({"name": "demo", "dependencies": {"lodash": "4.17.20"}}), encoding="utf-8"
    )
    (repo / "go.mod").write_text("module example.com/demo\n\nrequire golang.org/x/net v0.17.0\n", encoding="utf-8")
    (repo / "Cargo.toml").write_text('[package]\nname = "demo"\n[dependencies]\nopenssl = "0.10.50"\n', encoding="utf-8")

    (repo / "app.py").write_text(
        f"""
import requests
from flask import Flask, request

API_TOKEN = "{secret_value}"
app = Flask(__name__)

@app.get("/api/admin/export")
def admin_export():
    url = request.args.get("callback", "")
    return requests.get(url).text
""",
        encoding="utf-8",
    )
    (repo / "web.ts").write_text(
        """
import lodash from "lodash";
app.get("/api/users/:id", (req, res) => {
  res.json(lodash.merge({}, req.body));
});
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """
package main
import "net/http"
func handleAdmin(w http.ResponseWriter, r *http.Request) {
    http.Get(r.URL.Query().Get("url"))
}
""",
        encoding="utf-8",
    )
    (repo / "main.rs").write_text(
        """
use actix_web::get;
#[get("/api/rs/health")]
async fn health() -> &'static str { "ok" }
""",
        encoding="utf-8",
    )


def _write_osv_dir(osv_dir: Path) -> None:
    osv_dir.mkdir(parents=True, exist_ok=True)
    advisories = [
        {
            "id": "GHSA-PY-0001",
            "aliases": ["CVE-2026-0001"],
            "summary": "requests header leak",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"}}],
        },
        {
            "id": "GHSA-NPM-0001",
            "aliases": ["CVE-2026-0002"],
            "summary": "lodash prototype pollution",
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}}],
        },
        {
            "id": "GHSA-GO-0001",
            "aliases": ["CVE-2026-0003"],
            "summary": "x/net HTTP/2 rapid reset",
            "affected": [{"package": {"ecosystem": "Go", "name": "golang.org/x/net"}}],
        },
        {
            "id": "GHSA-RS-0001",
            "aliases": ["CVE-2026-0004"],
            "summary": "openssl lockfile-only advisory",
            "affected": [{"package": {"ecosystem": "crates.io", "name": "openssl"}}],
        },
    ]
    for adv in advisories:
        (osv_dir / f"{adv['id']}.json").write_text(json.dumps(adv), encoding="utf-8")


class _MockOpenAIServer:
    """In-process OpenAI-compatible chat completions mock capturing all outbound payloads."""

    def __init__(self, handler_fn: Any) -> None:
        self.requests: list[dict[str, Any]] = []
        self._handler_fn = handler_fn
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                parent.requests.append(body)
                content = parent._handler_fn(body)
                resp = json.dumps(
                    {
                        "id": "chatcmpl-test",
                        "object": "chat.completion",
                        "model": body.get("model", "mock-model"),
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
                        "usage": {"prompt_tokens": 500, "completion_tokens": 100},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _MockOpenAIServer:
        self._thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._server.shutdown()
        self._server.server_close()


def _make_router(base_url: str, *, input_cost: float = 0.0, output_cost: float = 0.0) -> ModelRouter:
    cfg = ModelsConfig(
        version="1.0",
        profiles={
            "red": ModelProfile(
                adapter="openai_compat",
                base_url=base_url,
                model="mock-red-v1",
                local=False,
                cost_per_1m_usd=CostRate(input=input_cost, output=output_cost),
            ),
            "skeptic": ModelProfile(
                adapter="openai_compat",
                base_url=base_url,
                model="mock-skeptic-v1",
                local=False,
                cost_per_1m_usd=CostRate(input=input_cost, output=output_cost),
            ),
        },
    )
    return ModelRouter(cfg, mission_id="test-proactive", redactor=Redactor())


def test_bundled_chains_match_repo_configs() -> None:
    repo_chains = default_chains_dir()
    bundled_chains = Path(__file__).resolve().parents[1] / "src" / "jamie" / "bundled_configs" / "chains"
    assert bundled_chains.is_dir()
    repo_files = sorted(p.name for p in repo_chains.glob("*.yaml"))
    bundled_files = sorted(p.name for p in bundled_chains.glob("*.yaml"))
    assert len(repo_files) == 5
    assert repo_files == bundled_files
    for name in repo_files:
        assert (bundled_chains / name).read_text(encoding="utf-8") == (repo_chains / name).read_text(encoding="utf-8")


def test_hunt_cli_e2e_polyglot_redaction_arena_cve_and_watch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    secret_val = "sk-" + "proj-" + "SUPERSECRETVALUE" + "9" * 24
    repo = tmp_path / "polyrepo"
    osv_dir = tmp_path / "osv"
    custom_chains = tmp_path / "custom_chains"
    custom_chains.mkdir()
    _write_polyglot_repo(repo, secret_value=secret_val)
    _write_osv_dir(osv_dir)

    (custom_chains / "custom_admin_export.yaml").write_text(
        """
id: chain-custom-admin-export
title: Custom Admin Export Exposure
severity: critical
cwes: ["CWE-862"]
match:
  entrypoint_path_regex: "^/api/admin/export"
  require_missing_auth: true
red_team_focus: Check if unauthenticated callers can trigger outbound export.
skeptic_disproof_checklist:
  - Is an auth decorator enforced?
""",
        encoding="utf-8",
    )
    invariants = tmp_path / "invariants.yaml"
    invariants.write_text(
        """
version: "1.0"
invariants:
  - id: inv-no-unauth-admin
    description: All /api/admin routes require auth.
    kind: require_auth_on_route
    pattern: "^/api/admin"
""",
        encoding="utf-8",
    )

    def responder(body: dict[str, Any]) -> str:
        if body.get("model") == "mock-red-v1":
            return json.dumps(
                {
                    "title": "Unauthenticated admin SSRF chain",
                    "hops": [{"file": "app.py", "line": 9, "reason": "unauthenticated admin export route"}],
                    "recommended_fix": "Require admin auth and validate outbound URL allowlist.",
                }
            )
        return json.dumps({"confirmed_risk": True, "rebuttal": "No auth guard or egress allowlist present."})

    with _MockOpenAIServer(responder) as srv:
        models_yaml = tmp_path / "models.yaml"
        models_yaml.write_text(
            f"""
version: "1.0"
profiles:
  deep_reasoning:
    adapter: openai_compat
    base_url: "{srv.base_url}"
    model: "mock-red-v1"
    local: false
    cost_per_1m_usd: {{ input: 2.0, output: 10.0 }}
  reviewer_fast:
    adapter: openai_compat
    base_url: "{srv.base_url}"
    model: "mock-skeptic-v1"
    local: false
    cost_per_1m_usd: {{ input: 1.0, output: 2.0 }}
""",
            encoding="utf-8",
        )

        # 1) Full jamie hunt with all 5 pillars
        rc = cli_main(
            [
                "hunt",
                str(repo),
                "--chains-dir",
                str(custom_chains),
                "--invariants",
                str(invariants),
                "--osv-dir",
                str(osv_dir),
                "--models",
                str(models_yaml),
                "--max-budget-usd",
                "1.0",
                "--json",
            ]
        )
        assert rc == 0
        report = json.loads(capsys.readouterr().out)

        assert set(["python", "typescript", "go", "rust"]).issubset(set(report["languages_detected"]))
        assert report["playbooks_loaded"] == 6  # 5 built-in + 1 custom
        assert len(report["invariant_violations"]) >= 1

        assert report["cve_source"] == "offline_osv"
        cve_by_pkg = {c["package_name"]: c["reachability"] for c in report["cve_findings"]}
        assert cve_by_pkg["requests"] == "REACHABLE"
        assert cve_by_pkg["lodash"] in ("IMPORTED", "REACHABLE")
        assert cve_by_pkg["golang.org/x/net"] == "LOCKFILE_ONLY"
        assert cve_by_pkg["openssl"] == "LOCKFILE_ONLY"

        assert len(report["arena_verdicts"]) >= 1
        survived = [v for v in report["arena_verdicts"] if v["status"] == "SURVIVED_SKEPTIC"]
        assert len(survived) >= 1
        assert all(v["verification_level"] == "architectural_risk" for v in survived)
        assert all(v["red_model"] == "mock-red-v1" and v["skeptic_model"] == "mock-skeptic-v1" for v in survived)

        # Secret redaction verified on every single outbound HTTP payload
        assert len(srv.requests) >= 2
        for req in srv.requests:
            raw_json = json.dumps(req)
            assert secret_val not in raw_json

        # 2) Incremental jamie watch delta tracking
        state_db = tmp_path / "watch_state.db"
        assert (
            cli_main(
                [
                    "watch",
                    str(repo),
                    "--state-db",
                    str(state_db),
                    "--once",
                    "--chains-dir",
                    str(custom_chains),
                    "--invariants",
                    str(invariants),
                    "--osv-dir",
                    str(osv_dir),
                    "--json",
                ]
            )
            == 0
        )
        cycle1 = json.loads(capsys.readouterr().out)
        assert len(cycle1["new_fingerprints"]) > 0

        assert (
            cli_main(
                [
                    "watch",
                    str(repo),
                    "--state-db",
                    str(state_db),
                    "--once",
                    "--chains-dir",
                    str(custom_chains),
                    "--invariants",
                    str(invariants),
                    "--osv-dir",
                    str(osv_dir),
                    "--json",
                ]
            )
            == 0
        )
        cycle2 = json.loads(capsys.readouterr().out)
        assert cycle2["new_fingerprints"] == []

        # Introduce new drift route and confirm only new drift is reported
        (repo / "extra.py").write_text(
            """
from flask import Flask
app = Flask(__name__)
@app.get("/api/admin/debug")
def admin_debug():
    return "debug"
""",
            encoding="utf-8",
        )
        assert (
            cli_main(
                [
                    "watch",
                    str(repo),
                    "--state-db",
                    str(state_db),
                    "--once",
                    "--chains-dir",
                    str(custom_chains),
                    "--invariants",
                    str(invariants),
                    "--osv-dir",
                    str(osv_dir),
                    "--json",
                ]
            )
            == 0
        )
        cycle3 = json.loads(capsys.readouterr().out)
        assert any("extra.py" in fp or "/api/admin/debug" in fp for fp in cycle3["new_fingerprints"])


def test_arena_fail_closed_invalid_json_hallucinated_hop_and_disproof(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write_polyglot_repo(repo, secret_value="sk-" + "proj-" + "ANOTHERSECRETVALUE" + "1" * 16)
    graph = build_security_context_graph(repo)
    playbooks = load_chain_playbooks()
    matches = evaluate_chain_playbooks(graph, playbooks, repo)
    assert matches
    match = matches[0]

    # Case 1: Invalid JSON from Red-Team -> REJECTED_INVALID_JSON (Skeptic not called)
    with _MockOpenAIServer(lambda _: "not valid json at all") as srv:
        verdict = run_red_vs_skeptic_arena(
            match,
            repo_root=repo,
            router=_make_router(srv.base_url),
            redactor=Redactor(),
            red_profile="red",
            skeptic_profile="skeptic",
        )
        assert verdict.status == "REJECTED_INVALID_JSON"
        assert len(srv.requests) == 1

    # Case 2: Path-traversal hop -> REJECTED_HALLUCINATED_HOP (Skeptic not called)
    def traversal_red(_: dict[str, Any]) -> str:
        return json.dumps({"title": "escape", "hops": [{"file": "../outside.py", "line": 1, "reason": "bad"}]})

    with _MockOpenAIServer(traversal_red) as srv:
        verdict = run_red_vs_skeptic_arena(
            match,
            repo_root=repo,
            router=_make_router(srv.base_url),
            redactor=Redactor(),
            red_profile="red",
            skeptic_profile="skeptic",
        )
        assert verdict.status == "REJECTED_HALLUCINATED_HOP"
        assert len(srv.requests) == 1

    # Case 3: Out-of-range line number -> REJECTED_HALLUCINATED_HOP (Skeptic not called)
    def bad_line_red(_: dict[str, Any]) -> str:
        return json.dumps({"title": "bad line", "hops": [{"file": "app.py", "line": 99999, "reason": "bad"}]})

    with _MockOpenAIServer(bad_line_red) as srv:
        verdict = run_red_vs_skeptic_arena(
            match,
            repo_root=repo,
            router=_make_router(srv.base_url),
            redactor=Redactor(),
            red_profile="red",
            skeptic_profile="skeptic",
        )
        assert verdict.status == "REJECTED_HALLUCINATED_HOP"
        assert len(srv.requests) == 1

    # Case 4: Skeptic disproves -> DISPROVED_BY_SKEPTIC
    def disproof(body: dict[str, Any]) -> str:
        if body.get("model") == "mock-red-v1":
            return json.dumps({"title": "maybe ssrf", "hops": [{"file": "app.py", "line": 9, "reason": "route"}]})
        return json.dumps({"confirmed_risk": False, "rebuttal": "Mitigated by upstream API gateway allowlist."})

    with _MockOpenAIServer(disproof) as srv:
        verdict = run_red_vs_skeptic_arena(
            match,
            repo_root=repo,
            router=_make_router(srv.base_url),
            redactor=Redactor(),
            red_profile="red",
            skeptic_profile="skeptic",
        )
        assert verdict.status == "DISPROVED_BY_SKEPTIC"
        assert "upstream API gateway" in verdict.skeptic_rebuttal
        assert len(srv.requests) == 2


def test_hunt_budget_cap_stops_further_arena_calls(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    _write_polyglot_repo(repo, secret_value="sk-" + "proj-" + "BUDGETSECRETVALUE" + "1" * 16)
    # Add a second vulnerable route so there are multiple chain matches
    (repo / "extra.py").write_text(
        """
import requests
from flask import Flask, request
app = Flask(__name__)
@app.get("/api/admin/fetch2")
def admin_fetch2():
    return requests.get(request.args.get("u", "")).text
""",
        encoding="utf-8",
    )

    def responder(body: dict[str, Any]) -> str:
        if body.get("model") == "mock-red-v1":
            return json.dumps({"title": "ssrf", "hops": [{"file": "app.py", "line": 9, "reason": "fetch"}]})
        return json.dumps({"confirmed_risk": True, "rebuttal": "confirmed"})

    with _MockOpenAIServer(responder) as srv:
        models_yaml = tmp_path / "models.yaml"
        models_yaml.write_text(
            f"""
version: "1.0"
profiles:
  deep_reasoning:
    adapter: openai_compat
    base_url: "{srv.base_url}"
    model: "mock-red-v1"
    local: false
    cost_per_1m_usd: {{ input: 2000.0, output: 2000.0 }}
  reviewer_fast:
    adapter: openai_compat
    base_url: "{srv.base_url}"
    model: "mock-skeptic-v1"
    local: false
    cost_per_1m_usd: {{ input: 2000.0, output: 2000.0 }}
""",
            encoding="utf-8",
        )
        rc = cli_main(
            [
                "hunt",
                str(repo),
                "--models",
                str(models_yaml),
                "--max-budget-usd",
                "0.01",
                "--json",
            ]
        )
        assert rc == 0
        report = json.loads(capsys.readouterr().out)
        assert len(report["chain_matches"]) >= 2
        assert len(report["arena_verdicts"]) == 1
        assert report["total_llm_cost_usd"] >= 0.01


def test_hunt_prints_explicit_not_checked_when_no_osv_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "reqrepo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.19.0\npyyaml==5.3\n", encoding="utf-8")

    rc = cli_main(["hunt", str(repo)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "not checked (no --osv-dir or --osv-online)" in out

    rc_json = cli_main(["hunt", str(repo), "--json"])
    assert rc_json == 0
    report = json.loads(capsys.readouterr().out)
    assert report["cve_source"] == "none"
    assert report["cve_findings"] == []
