"""Commit 4 (v0.3.0) tests: Multi-language White-Box Security Context Graph & bounded slice extractor."""

from __future__ import annotations

from pathlib import Path

from jamie.graph.context_graph import build_security_context_graph, extract_context_slice


def test_context_graph_covers_python_js_go_java_rust_c_and_iac(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import sqlite3\n"
        "from helpers import load_note\n"
        "@app.get('/api/admin/export')\n"
        "def export(cur, uid):\n"
        "    load_note(uid)\n"
        "    return cur.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        encoding="utf-8",
    )
    (tmp_path / "helpers.py").write_text("def load_note(uid):\n    return str(uid)\n", encoding="utf-8")
    (tmp_path / "api.ts").write_text(
        "import express from 'express'\n"
        "app.post('/api/run', (req, res) => { child_process.exec(req.body.cmd) })\n",
        encoding="utf-8",
    )
    (tmp_path / "main.go").write_text(
        'import (\n  "os/exec"\n)\n'
        'func main() { http.HandleFunc("/ping", handler); exec.Command("ping") }\n',
        encoding="utf-8",
    )
    (tmp_path / "Controller.java").write_text(
        'import java.io.ObjectInputStream;\n'
        '@GetMapping("/api/items")\n'
        'public void items() { Runtime.getRuntime().exec(cmd); }\n',
        encoding="utf-8",
    )
    (tmp_path / "lib.rs").write_text(
        'use std::process::Command;\n'
        '#[get("/status")]\n'
        'fn status() { Command::new("ls"); }\n',
        encoding="utf-8",
    )
    (tmp_path / "native.c").write_text(
        '#include <stdlib.h>\n'
        'int main(int argc, char **argv) { system(argv[1]); return 0; }\n',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nUSER root\n", encoding="utf-8")

    graph = build_security_context_graph(tmp_path)
    assert {"python", "typescript", "go", "java", "rust", "c"}.issubset(set(graph.languages_detected))
    assert len(graph.entrypoints) >= 6
    assert len(graph.sinks) >= 6
    assert len(graph.imports) >= 5
    assert len(graph.iac_amplifiers) >= 1

    py_ep = next(ep for ep in graph.entrypoints if ep.language == "python")
    sl = extract_context_slice(graph, tmp_path, py_ep, max_lines=80)
    assert "app.py" in sl.files
    assert "helpers.py" in sl.files
    assert "sql" in sl.sink_kinds
    assert len(sl.iac_amplifiers) >= 1
    assert len(sl.code_excerpt.splitlines()) <= 80
