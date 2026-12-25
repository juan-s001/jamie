"""Regression tests for v0.1.3 Commit 3: external telemetry corpus, CWE-22 SAST, and shlex.quote severity."""

from __future__ import annotations

from pathlib import Path

from jamie.agents.ast_sast import scan_python_ast_sast
from jamie.oracles.detection import DetectionOracle, DetectionRule, load_telemetry_corpus
from jamie.runtime.runner import _blue_team_rule_for_cwe


def test_external_telemetry_corpus_validates_all_shipped_cwes() -> None:
    corpus_path = Path(__file__).resolve().parents[1] / "configs" / "telemetry_corpus.yaml"
    assert corpus_path.is_file()

    oracle = DetectionOracle()
    for cwe in ("CWE-862", "CWE-89", "CWE-78", "CWE-94", "CWE-502", "CWE-22"):
        corpus = load_telemetry_corpus(corpus_path, cwe)
        # Must contain multiple benign events + cross-CWE negatives + at least one positive alert
        assert any(ev.expected_alert for ev in corpus)
        assert sum(1 for ev in corpus if not ev.expected_alert) >= 6

        rule = _blue_team_rule_for_cwe(cwe)
        res = oracle.evaluate(rule, corpus)
        assert res.passed is True
        assert res.true_positives >= 1
        assert res.false_positives == 0

    # An overly broad rule must fail with false positives against the external corpus
    broad_rule = DetectionRule(rule_id="DET-BROAD", title="Overly broad", match_fields={})
    broad_res = oracle.evaluate(broad_rule, load_telemetry_corpus(corpus_path, "CWE-89"))
    assert broad_res.passed is False
    assert broad_res.false_positives >= 6


def test_ast_sast_detects_cwe22_and_respects_containment_guard(tmp_path: Path) -> None:
    app_file = tmp_path / "files_api.py"
    app_file.write_text(
        "\n".join(
            [
                "import os",
                "from pathlib import Path",
                "",
                "def unsafe_open(base: str, name: str) -> str:",
                "    with open(os.path.join(base, name)) as fh:",
                "        return fh.read()",
                "",
                "def unsafe_path_div(base: Path, name: str) -> str:",
                "    return (base / name).read_text()",
                "",
                "def safe_contained(base: Path, name: str) -> str:",
                "    target = (base / name).resolve()",
                "    if not target.is_relative_to(base.resolve()):",
                "        raise ValueError('escape')",
                "    return (base / name).read_text()",
            ]
        ),
        encoding="utf-8",
    )

    findings = scan_python_ast_sast(tmp_path)
    cwe22 = [f for f in findings if f.cwe == "CWE-22"]
    assert len(cwe22) == 2
    assert {f.sink_symbol for f in cwe22} == {"open", "Path.read_text"}


def test_ast_sast_downgrades_shlex_quote_shell_true_to_medium(tmp_path: Path) -> None:
    script = tmp_path / "runner_helper.py"
    script.write_text(
        "\n".join(
            [
                "import shlex",
                "import subprocess",
                "",
                "def quoted_cmd(d: str):",
                '    return subprocess.run("ls " + shlex.quote(d), shell=True)',
                "",
                "def raw_cmd(d: str):",
                '    return subprocess.run("ls " + d, shell=True)',
            ]
        ),
        encoding="utf-8",
    )

    findings = [f for f in scan_python_ast_sast(tmp_path) if f.cwe == "CWE-78"]
    assert len(findings) == 2
    by_line = {f.line_number: f for f in findings}
    assert by_line[5].severity == "medium"
    assert "shlex.quote()" in by_line[5].summary
    assert by_line[8].severity == "high"
