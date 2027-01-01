"""Multi-language White-Box Security Context Graph & bounded slice extractor.

Builds a deterministic cross-file graph linking Entrypoints, Functions/Call edges,
Auth guards, Sensitive Sinks, Imported Symbols, and IaC Amplifiers across:
Python (full AST), JS/TS, Go, Java, Rust, and C/C++ (structured extractors).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from jamie.core.schemas import StrictModel
from jamie.oracles.iac import IaCOracle

_AUTH_TOKENS: tuple[str, ...] = (
    "login_required",
    "auth_required",
    "requires_auth",
    "requires_admin",
    "require_admin",
    "require_role",
    "verify_token",
    "verify_tenant",
    "check_auth",
    "preauthorize",
    "secured",
    "rolesallowed",
    "jwt",
    "bearer",
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".mypy_cache", ".pytest_cache"}
)

_LANG_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".hpp": "cpp",
}


class GraphEntrypoint(StrictModel):
    entrypoint_id: str
    language: str
    file_path: str
    line_number: int
    name: str
    route_path: str = ""
    http_method: str = ""
    has_auth_guard: bool = False
    callees: list[str] = []


class GraphFunction(StrictModel):
    func_id: str
    language: str
    file_path: str
    line_number: int
    end_line: int
    name: str
    callees: list[str] = []
    has_auth_check: bool = False


class GraphSink(StrictModel):
    sink_id: str
    language: str
    file_path: str
    line_number: int
    kind: str
    symbol: str
    enclosing_function: str = ""


class GraphImport(StrictModel):
    language: str
    file_path: str
    line_number: int
    module: str
    symbols: list[str] = []


class GraphIaCAmplifier(StrictModel):
    rule_id: str
    severity: str
    file_path: str
    message: str


class ContextSlice(StrictModel):
    entrypoint_id: str
    title: str
    language: str
    files: list[str]
    hops: list[str]
    sink_kinds: list[str]
    iac_amplifiers: list[str]
    code_excerpt: str


class SecurityContextGraph(StrictModel):
    repo_root: str
    languages_detected: list[str]
    entrypoints: list[GraphEntrypoint] = []
    functions: list[GraphFunction] = []
    sinks: list[GraphSink] = []
    imports: list[GraphImport] = []
    iac_amplifiers: list[GraphIaCAmplifier] = []

    def summary(self) -> dict[str, Any]:
        return {
            "languages_detected": self.languages_detected,
            "entrypoints": len(self.entrypoints),
            "functions": len(self.functions),
            "sinks": len(self.sinks),
            "imports": len(self.imports),
            "iac_amplifiers": len(self.iac_amplifiers),
        }


def _iter_source_files(repo_root: Path) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    if not repo_root.exists():
        return found
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        lang = _LANG_BY_EXT.get(path.suffix.lower())
        if lang is not None:
            found.append((path, lang))
    return found


def _has_auth_keyword(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in _AUTH_TOKENS)


def _py_call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        owner = call.func.value.id if isinstance(call.func.value, ast.Name) else ""
        return f"{owner}.{call.func.attr}" if owner else call.func.attr
    return ""


def _py_sink_kind(symbol: str) -> str | None:
    low = symbol.lower()
    if any(k in low for k in ("execute", "executemany", "raw")):
        return "sql"
    if any(k in low for k in ("subprocess.", "os.system", "os.popen")):
        return "shell"
    if low in ("eval", "exec") or low.endswith(".eval"):
        return "code_exec"
    if any(k in low for k in ("pickle.", "yaml.load", "marshal.")):
        return "deser"
    if any(k in low for k in ("open", "send_file", "read_text", "write_text")):
        return "file_read"
    if any(k in low for k in ("requests.", "httpx.", "urllib.", "urlopen", "fetch")):
        return "http_egress"
    return None


def _py_extract_imports(tree: ast.AST, rel: str) -> list[GraphImport]:
    imports: list[GraphImport] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(GraphImport(language="python", file_path=rel, line_number=node.lineno, module=alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            syms = [a.name for a in node.names]
            imports.append(
                GraphImport(language="python", file_path=rel, line_number=node.lineno, module=node.module, symbols=syms)
            )
    return imports


def _py_extract_route_decorator(dec: ast.expr) -> tuple[str, str] | None:
    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
        return None
    if dec.func.attr not in ("route", "get", "post", "put", "delete", "patch"):
        return None
    if not dec.args or not isinstance(dec.args[0], ast.Constant) or not isinstance(dec.args[0].value, str):
        return None
    return dec.func.attr.upper(), dec.args[0].value


def _extract_python_file(path: Path, rel: str, graph: SecurityContextGraph) -> None:
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src)
    except SyntaxError:
        return
    graph.imports.extend(_py_extract_imports(tree, rel))
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
        callees = sorted({c for n in ast.walk(node) if isinstance(n, ast.Call) and (c := _py_call_name(n))})
        dec_text = " ".join(ast.unparse(d) for d in node.decorator_list) if node.decorator_list else ""
        has_auth = _has_auth_keyword(dec_text) or any(_has_auth_keyword(c) for c in callees)
        graph.functions.append(
            GraphFunction(
                func_id=f"fn:{rel}:{node.name}",
                language="python",
                file_path=rel,
                line_number=node.lineno,
                end_line=end_line,
                name=node.name,
                callees=callees,
                has_auth_check=has_auth,
            )
        )
        for dec in node.decorator_list:
            rt = _py_extract_route_decorator(dec)
            if rt is not None:
                method, route_path = rt
                graph.entrypoints.append(
                    GraphEntrypoint(
                        entrypoint_id=f"ep:{rel}:{node.name}",
                        language="python",
                        file_path=rel,
                        line_number=node.lineno,
                        name=node.name,
                        route_path=route_path,
                        http_method=method,
                        has_auth_guard=has_auth,
                        callees=callees,
                    )
                )
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                sym = _py_call_name(sub)
                kind = _py_sink_kind(sym)
                if kind is not None:
                    graph.sinks.append(
                        GraphSink(
                            sink_id=f"sink:{rel}:{sub.lineno}:{sym}",
                            language="python",
                            file_path=rel,
                            line_number=sub.lineno,
                            kind=kind,
                            symbol=sym,
                            enclosing_function=node.name,
                        )
                    )


_MULTI_LANG_PATTERNS: dict[str, dict[str, list[tuple[str, str]]]] = {
    "javascript": {
        "entrypoint": [(r"\b(?:app|router)\.(get|post|put|delete|patch)\(\s*['\"]([^'\"]+)['\"]", "route")],
        "sink": [
            (r"\bchild_process\.(?:exec|execSync|spawn)\b", "shell"),
            (r"\beval\s*\(", "code_exec"),
            (r"\.(?:query|execute)\s*\(", "sql"),
            (r"\b(?:fetch|axios\.(?:get|post))\s*\(", "http_egress"),
            (r"\bfs\.(?:readFile|readFileSync|writeFile)\b", "file_read"),
        ],
        "import": [(r"(?:import\s+.+\s+from\s+['\"]([^'\"]+)['\"]|require\(\s*['\"]([^'\"]+)['\"]\s*\))", "imp")],
    },
    "go": {
        "entrypoint": [(r"\b(?:HandleFunc|GET|POST|PUT|DELETE)\(\s*\"([^\"]+)\"", "route")],
        "sink": [
            (r"\bexec\.Command\s*\(", "shell"),
            (r"\.(?:Query|QueryRow|Exec)\s*\(", "sql"),
            (r"\bhttp\.(?:Get|Post|Do)\s*\(", "http_egress"),
            (r"\bos\.(?:Open|ReadFile|WriteFile)\s*\(", "file_read"),
        ],
        "import": [(r"^\s*\"([a-zA-Z0-9_./-]+)\"\s*$", "imp")],
    },
    "java": {
        "entrypoint": [(r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping)\(\s*\"?([^)\"]+)\"?", "route")],
        "sink": [
            (r"\bRuntime\.getRuntime\(\)\.exec\b", "shell"),
            (r"\b(?:executeQuery|executeUpdate|createNativeQuery)\s*\(", "sql"),
            (r"\bObjectInputStream\b", "deser"),
            (r"\b(?:RestTemplate|HttpClient|URL\()", "http_egress"),
            (r"\bnew\s+File(?:InputStream)?\s*\(", "file_read"),
        ],
        "import": [(r"^\s*import\s+([a-zA-Z0-9_.*]+);", "imp")],
    },
    "rust": {
        "entrypoint": [(r"#\[(get|post|put|delete)\(\s*\"([^\"]+)\"", "route")],
        "sink": [
            (r"\bCommand::new\s*\(", "shell"),
            (r"\bsqlx::query", "sql"),
            (r"\breqwest::(?:get|Client)\b", "http_egress"),
            (r"\bstd::fs::(?:read|write|File::open)\b", "file_read"),
            (r"\bunsafe\s*\{", "memory_unsafe"),
        ],
        "import": [(r"^\s*use\s+([a-zA-Z0-9_:]+)", "imp")],
    },
    "c": {
        "entrypoint": [(r"\b(?:int|void|char\s*\*)\s+(main|handle_\w+|serve_\w+)\s*\(", "func")],
        "sink": [
            (r"\b(?:system|popen|execve?)\s*\(", "shell"),
            (r"\b(?:strcpy|strcat|sprintf|gets)\s*\(", "memory_unsafe"),
            (r"\bfopen\s*\(", "file_read"),
        ],
        "import": [(r"^\s*#include\s*[<\"]([^>\"]+)[>\"]", "imp")],
    },
}
_MULTI_LANG_PATTERNS["typescript"] = _MULTI_LANG_PATTERNS["javascript"]
_MULTI_LANG_PATTERNS["cpp"] = _MULTI_LANG_PATTERNS["c"]


def _scan_multilang_line(
    line: str,
    lineno: int,
    rel: str,
    lang: str,
    specs: dict[str, list[tuple[str, str]]],
    graph: SecurityContextGraph,
    file_has_auth: bool,
) -> None:
    for pat, _kind in specs.get("entrypoint", []):
        m = re.search(pat, line)
        if m:
            method = m.group(1).upper() if m.lastindex and m.lastindex >= 2 else "HANDLER"
            rpath = m.group(2) if m.lastindex and m.lastindex >= 2 else m.group(1)
            graph.entrypoints.append(
                GraphEntrypoint(
                    entrypoint_id=f"ep:{rel}:{lineno}",
                    language=lang,
                    file_path=rel,
                    line_number=lineno,
                    name=rpath,
                    route_path=rpath,
                    http_method=method,
                    has_auth_guard=file_has_auth,
                )
            )
    for pat, sink_kind in specs.get("sink", []):
        m = re.search(pat, line)
        if m:
            sym = m.group(0).strip().rstrip("(")
            graph.sinks.append(
                GraphSink(
                    sink_id=f"sink:{rel}:{lineno}:{sym}",
                    language=lang,
                    file_path=rel,
                    line_number=lineno,
                    kind=sink_kind,
                    symbol=sym,
                )
            )
    for pat, _ in specs.get("import", []):
        m = re.search(pat, line)
        if m:
            mod = next((g for g in m.groups() if g), "")
            if mod:
                graph.imports.append(GraphImport(language=lang, file_path=rel, line_number=lineno, module=mod))


def _extract_multilang_file(path: Path, rel: str, lang: str, graph: SecurityContextGraph) -> None:
    specs = _MULTI_LANG_PATTERNS.get(lang)
    if specs is None:
        return
    src = path.read_text(encoding="utf-8", errors="replace")
    file_has_auth = _has_auth_keyword(src)
    for lineno, line in enumerate(src.splitlines(), start=1):
        _scan_multilang_line(line, lineno, rel, lang, specs, graph, file_has_auth)


def build_security_context_graph(repo_root: Path) -> SecurityContextGraph:
    """Build a deterministic multi-language White-Box Security Context Graph for `repo_root`."""
    resolved = repo_root.resolve()
    graph = SecurityContextGraph(repo_root=str(resolved), languages_detected=[])
    langs: set[str] = set()
    for path, lang in _iter_source_files(resolved):
        langs.add(lang)
        rel = path.relative_to(resolved).as_posix()
        if lang == "python":
            _extract_python_file(path, rel, graph)
        else:
            _extract_multilang_file(path, rel, lang, graph)
    iac_findings = IaCOracle().scan_directory(resolved, fail_on_high=False).findings if resolved.exists() else []
    for f in iac_findings:
        graph.iac_amplifiers.append(
            GraphIaCAmplifier(rule_id=f.rule_id, severity=f.severity, file_path=f.file_path, message=f.message)
        )
    return graph.model_copy(update={"languages_detected": sorted(langs)})


def extract_context_slice(
    graph: SecurityContextGraph,
    repo_root: Path,
    entrypoint: GraphEntrypoint,
    *,
    max_lines: int = 160,
) -> ContextSlice:
    """Extract a bounded multi-file white-box slice around an entrypoint, its callees, sinks, and IaC amplifiers."""
    related_sinks = [s for s in graph.sinks if s.file_path == entrypoint.file_path]
    callee_set = set(entrypoint.callees)
    related_fns = [f for f in graph.functions if f.name in callee_set and f.file_path != entrypoint.file_path]
    files = sorted({entrypoint.file_path, *(f.file_path for f in related_fns)})
    hops = [f"{entrypoint.file_path}:{entrypoint.line_number} ({entrypoint.name})"]
    for fn in related_fns[:5]:
        hops.append(f"{fn.file_path}:{fn.line_number} ({fn.name})")
    for s in related_sinks[:5]:
        hops.append(f"{s.file_path}:{s.line_number} [sink:{s.kind}:{s.symbol}]")

    excerpt_lines: list[str] = []
    repo_resolved = repo_root.resolve()
    for rel in files:
        if len(excerpt_lines) >= max_lines:
            break
        full = (repo_resolved / rel).resolve()
        if not full.is_relative_to(repo_resolved) or not full.is_file():
            continue
        excerpt_lines.append(f"=== {rel} ===")
        budget = max(10, max_lines - len(excerpt_lines))
        for idx, line in enumerate(full.read_text(encoding="utf-8", errors="replace").splitlines()[:budget], start=1):
            excerpt_lines.append(f"{idx}: {line}")

    return ContextSlice(
        entrypoint_id=entrypoint.entrypoint_id,
        title=f"{entrypoint.http_method} {entrypoint.route_path or entrypoint.name}",
        language=entrypoint.language,
        files=files,
        hops=hops,
        sink_kinds=sorted({s.kind for s in related_sinks}),
        iac_amplifiers=sorted({a.rule_id for a in graph.iac_amplifiers}),
        code_excerpt="\n".join(excerpt_lines[:max_lines]),
    )
