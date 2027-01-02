"""Regression tests for 1-hop intra-file interprocedural taint tracking."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.ast_sast import scan_python_ast_sast


def test_moved_open_sink_in_parameterized_helper_is_detected(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        """
def read_helper(p):
    target = p
    return open(target).read()

def f1(request):
    user_path = request.args.get("p")
    return read_helper(user_path)
""",
        encoding="utf-8",
    )
    findings = scan_python_ast_sast(tmp_path)
    cwe22 = [f for f in findings if f.cwe == "CWE-22"]
    assert len(cwe22) == 1
    assert cwe22[0].function_name == "read_helper"
    assert cwe22[0].sink_symbol == "open"


def test_guarded_helper_and_basename_sanitized_caller_are_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "safe.py").write_text(
        """
import os
from pathlib import Path

BASE = Path("/srv/data")

def safe_helper(p):
    resolved = Path(p).resolve()
    if not resolved.is_relative_to(BASE):
        raise ValueError("denied")
    return open(resolved).read()

def raw_helper(p):
    return open(p).read()

def route_safe(request):
    return safe_helper(request.args.get("p"))

def route_basename(request):
    return raw_helper(os.path.basename(request.args["p"]))
""",
        encoding="utf-8",
    )
    findings = scan_python_ast_sast(tmp_path)
    assert [f for f in findings if f.cwe == "CWE-22"] == []


def test_moved_cmd_and_sql_sinks_in_helpers_are_detected(tmp_path: Path) -> None:
    (tmp_path / "helpers.py").write_text(
        """
import subprocess

def run_cmd(cmd):
    return subprocess.run(cmd, shell=True)

def run_query(cursor, q):
    return cursor.execute(q)

def handler(request, cursor):
    run_cmd(request.args["cmd"])
    run_query(cursor, f"SELECT * FROM users WHERE name='{request.args['u']}'")
""",
        encoding="utf-8",
    )
    findings = scan_python_ast_sast(tmp_path)
    cwes = {(f.cwe, f.function_name) for f in findings}
    assert ("CWE-78", "run_cmd") in cwes
    assert ("CWE-89", "run_query") in cwes
