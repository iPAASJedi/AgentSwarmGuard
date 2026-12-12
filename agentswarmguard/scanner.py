"""A deliberately simple static scanner (SAST stand-in).

Like real SAST tools it reasons about code without running it, so it over-reports:
it flags every HTML f-string, even when the values are escaped. That is what gives the
triage agent false positives to rule out. In a client setting, replace this with the
client's own scanner output (SonarQube, Semgrep, Checkmarx...) loaded from JSON.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field

SECRET_NAME = re.compile(r"(password|passwd|secret|api_?key|token)", re.IGNORECASE)
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}

RULES = {
    "PY-SQLI": ("critical", "CWE-89", "SQL query built from a formatted string"),
    "PY-XSS": ("high", "CWE-79", "HTML built from a formatted string with interpolated values"),
    "PY-SECRET": ("high", "CWE-798", "Hardcoded credential"),
    "PY-YAML": ("high", "CWE-502", "yaml.load with an unsafe Loader"),
}


@dataclass
class Finding:
    id: str
    rule: str
    severity: str
    cwe: str
    file: str
    line: int
    message: str
    language: str = "python"
    source: str = "demo-sast"
    effort_minutes: int | None = None  # the scanner's own remediation estimate, if it gives one
    created_at: str | None = None  # when the scanner first reported it (ISO 8601)
    end_line: int | None = None
    start_col: int | None = None
    end_col: int | None = None
    external_key: str | None = None  # e.g. the SonarQube issue key
    flow: list = field(default_factory=list)  # taint path, source first: [{"file","line","msg"}]

    def to_dict(self) -> dict:
        return asdict(self)


def _make(rule: str, file: str, line: int) -> Finding:
    severity, cwe, message = RULES[rule]
    digest = hashlib.sha1(f"{rule}:{file}:{line}".encode()).hexdigest()[:6]
    return Finding(f"{rule}-{digest}", rule, severity, cwe, file, line, message)


def _is_formatted(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return any(isinstance(s, ast.Constant) and isinstance(s.value, str) for s in (node.left, node.right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self, rel: str, safe_loaders: set[str] | None = None):
        self.rel = rel
        self.found: list[Finding] = []
        self.safe_loaders = {"SafeLoader", "CSafeLoader"} | (safe_loaders or set())

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in ("execute", "executemany") and node.args:
            if _is_formatted(node.args[0]) and len(node.args) == 1:
                self.found.append(_make("PY-SQLI", self.rel, node.lineno))
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "load"
            and isinstance(func.value, ast.Name)
            and func.value.id == "yaml"
        ):
            loader = next((k.value for k in node.keywords if k.arg == "Loader"), None)
            name = loader.attr if isinstance(loader, ast.Attribute) else getattr(loader, "id", None)
            safe = name in self.safe_loaders
            if not safe:
                self.found.append(_make("PY-YAML", self.rel, node.lineno))
        self.generic_visit(node)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        text = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        if "<" in text and any(isinstance(v, ast.FormattedValue) for v in node.values):
            self.found.append(_make("PY-XSS", self.rel, node.lineno))
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and len(node.value.value) >= 8:
            for target in node.targets:
                if isinstance(target, ast.Name) and SECRET_NAME.search(target.id):
                    self.found.append(_make("PY-SECRET", self.rel, node.lineno))
        self.generic_visit(node)


def scan_file(root: str, rel: str) -> list[Finding]:
    path = os.path.join(root, rel)
    try:
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=rel)
    except (SyntaxError, UnicodeDecodeError, FileNotFoundError):
        return []
    # classes in this file that subclass yaml.SafeLoader are safe loaders too
    safe_loaders = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef)
        and any(getattr(b, "attr", getattr(b, "id", "")) in ("SafeLoader", "CSafeLoader") for b in node.bases)
    }
    visitor = _Visitor(rel, safe_loaders)
    visitor.visit(tree)
    return visitor.found


def scan_repo(root: str, include_tests: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
            if not include_tests and (rel.startswith("tests/") or name.startswith("test_")):
                continue
            findings.extend(scan_file(root, rel))
    return findings


def load_findings(path: str, types: list[str] | None = None) -> list[Finding]:
    """Load scanner output: this tool's own format, or a SonarQube issues export."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and isinstance(data.get("issues"), list):
        from .sonar import parse_sonar

        return parse_sonar(data, types=types)
    items = data["findings"] if isinstance(data, dict) else data
    known = set(Finding.__dataclass_fields__)
    return [Finding(**{k: v for k, v in item.items() if k in known}) for item in items]


def write_findings(findings: list[Finding], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"scanner": "agentswarmguard-demo-sast", "findings": [x.to_dict() for x in findings]}, f, indent=2)
        f.write("\n")
