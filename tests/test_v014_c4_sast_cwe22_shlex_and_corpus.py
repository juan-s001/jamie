"""Regression tests for v0.1.4 Commit 4: 5/5 CWE-22 forms, shlex.quote FP suppression, and --telemetry-corpus."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from jamie.agents.ast_sast import scan_python_ast_sast
from jamie.cli.main import main as cli_main
from jamie.policy.roe import sign_roe_hmac


def test_cwe22_catches_all_five_vulnerable_forms_with_zero_safe_fps(tmp_path: Path) -> None:
    vuln_file = tmp_path / "views.py"
    vuln_file.write_text(
        "\n".join(
            [
                "import os",
                "import pathlib",
                "from pathlib import Path",
                "",
                "BASE = '/srv/uploads'",
                "",
                "# 5 vulnerable forms:",
                "def v1_os_path_join(name):",
                "    return open(os.path.join(BASE, name)).read()",
                "",
                "def v2_path_div(name):",
                "    return (Path(BASE) / name).read_text()",
                "",
                "def v3_open_subscript(request):",
                "    return open(request.args['p']).read()",
                "",
                "def v4_send_file(filename):",
                "    return send_file(filename)",
                "",
                "def v5_pathlib_path_two_args(name):",
                "    return pathlib.Path(BASE, name).read_text()",
                "",
                "# 3 safe forms:",
                "def s1_static_open():",
                "    return open('static.txt').read()",
                "",
                "def s2_is_relative_to(name):",
                "    p = (Path(BASE) / name).resolve()",
                "    if not p.is_relative_to(Path(BASE).resolve()):",
                "        raise ValueError('escape')",
                "    return p.read_text()",
                "",
                "def s3_commonpath(name):",
                "    full = os.path.join(BASE, name)",
                "    if os.path.commonpath([BASE, full]) != BASE:",
                "        raise ValueError('escape')",
                "    return open(full).read()",
            ]
        ),
        encoding="utf-8",
    )

    findings = [f for f in scan_python_ast_sast(tmp_path) if f.cwe == "CWE-22"]
    assert len(findings) == 5
    lines = {f.line_number for f in findings}
    assert lines == {9, 12, 15, 18, 21}


def test_shlex_quote_full_vs_partial_cwe78_precision(tmp_path: Path) -> None:
    script = tmp_path / "cmds.py"
    script.write_text(
        "\n".join(
            [
                "import shlex",
                "import subprocess",
                "",
                "def safe_concat(d):",
                "    return subprocess.run('ls ' + shlex.quote(d), shell=True)",
                "",
                "def safe_fstring(a, b):",
                "    return subprocess.run(f'diff {shlex.quote(a)} {shlex.quote(b)}', shell=True)",
                "",
                "def partial_quote_still_vuln(a, b):",
                "    return subprocess.run('diff ' + shlex.quote(a) + ' ' + b, shell=True)",
                "",
                "def raw_fstring_vuln(a):",
                "    return subprocess.run(f'ls {a}', shell=True)",
            ]
        ),
        encoding="utf-8",
    )

    findings = [f for f in scan_python_ast_sast(tmp_path) if f.cwe == "CWE-78"]
    assert len(findings) == 2
    assert {f.line_number for f in findings} == {11, 14}
    assert all(f.severity == "high" for f in findings)


def test_custom_telemetry_corpus_cli_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "v014-corpus-secret"
    target = tmp_path / "app"
    target.mkdir()
    (target / "svc.py").write_text(
        "def run_q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )

    custom_corpus = tmp_path / "custom_corpus.yaml"
    custom_corpus.write_text(
        yaml.safe_dump(
            {
                "version": "1.0",
                "benign": [
                    {
                        "event_id": "custom-benign-1",
                        "source": "custom_siem",
                        "fields": {"query_mode": "parameterized", "cwe_category": "none"},
                    }
                ],
                "alerts": {
                    "CWE-89": [
                        {
                            "event_id": "custom-alert-89",
                            "source": "custom_siem",
                            "fields": {"query_mode": "interpolated", "cwe_category": "CWE-89"},
                        }
                    ]
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    base_roe = Path(__file__).resolve().parents[1] / "configs" / "roe.lab.yaml"
    roe_dict = yaml.safe_load(base_roe.read_text(encoding="utf-8"))
    roe_dict["mission_id"] = "m-v014-c4"
    roe_dict["scope"]["repos"] = [str(target)]
    from datetime import UTC, datetime, timedelta

    _now = datetime.now(UTC)
    roe_dict["authorization"]["window_utc"] = {
        "start": (_now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end": (_now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    roe_dict["authorization"]["signature"]["scheme"] = "hmac-sha256"
    roe_dict["authorization"]["signature"]["value"] = sign_roe_hmac(roe_dict, secret)
    roe_path = tmp_path / "roe.yaml"
    roe_path.write_text(yaml.safe_dump(roe_dict, sort_keys=False), encoding="utf-8")

    monkeypatch.setenv("JAMIE_C4_KEY", secret)
    rc = cli_main(
        [
            "run",
            "--roe",
            str(roe_path),
            "--db",
            str(tmp_path / "bb.sqlite"),
            "--target",
            str(target),
            "--telemetry-corpus",
            str(custom_corpus),
            "--hmac-key-env",
            "JAMIE_C4_KEY",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["detection_rules_passed"] >= 1
