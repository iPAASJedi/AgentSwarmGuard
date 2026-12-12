"""AST-based fixes (codemods).

The code is parsed into a concrete syntax tree with LibCST, a known-safe pattern is
applied to the tree, and the tree is written back. LibCST keeps comments and formatting,
so the diff a reviewer sees is only the change itself, and the same finding always gets
the same fix. The model never writes these edits: it only chooses to call them.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass

import libcst as cst
from libcst.metadata import MetadataWrapper, PositionProvider


@dataclass
class FixResult:
    changed: bool
    message: str
    diff: str = ""
    test_path: str | None = None  # a delta test the pattern can generate, relative to the repo
    test_source: str | None = None


class _AtLine(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, line: int):
        super().__init__()
        self.line = line
        self.applied = 0
        self.note = ""

    def _on_line(self, node: cst.CSTNode) -> bool:
        pos = self.get_metadata(PositionProvider, node)
        return pos.start.line <= self.line <= pos.end.line


class SqlFstringToParams(_AtLine):
    """cursor.execute(f"... WHERE a = '{x}'")  ->  cursor.execute("... WHERE a = ?", (x,))"""

    def __init__(self, line: int, placeholder: str = "?"):
        super().__init__(line)
        self.placeholder = placeholder

    def leave_Call(self, original: cst.Call, updated: cst.Call) -> cst.BaseExpression:
        func = updated.func
        if not (isinstance(func, cst.Attribute) and func.attr.value in ("execute", "executemany")):
            return updated
        if len(updated.args) != 1 or not self._on_line(original):
            return updated
        query = updated.args[0].value
        if not isinstance(query, cst.FormattedString):
            self.note = "the query is not an f-string, so no AST pattern applies"
            return updated
        pieces: list[str] = []
        params: list[cst.BaseExpression] = []
        strip_opening_quote = False
        for part in query.parts:
            if isinstance(part, cst.FormattedStringText):
                text = part.value
                if strip_opening_quote and text[:1] in ("'", '"'):
                    text = text[1:]
                strip_opening_quote = False
                pieces.append(text)
                continue
            if part.format_spec or part.conversion:
                self.note = "the f-string uses a format spec or conversion; needs a manual fix"
                return updated
            # '{x}' in SQL becomes ? : drop the SQL quotes around the value
            if pieces and pieces[-1][-1:] in ("'", '"'):
                pieces[-1] = pieces[-1][:-1]
                strip_opening_quote = True
            pieces.append(self.placeholder)
            params.append(part.expression)
        if not params:
            return updated
        sql = "".join(pieces).replace("{{", "{").replace("}}", "}")
        prefix = query.start.replace("f", "").replace("F", "")
        new_query = cst.SimpleString(f"{prefix}{sql}{query.end}")
        if len(params) == 1:
            params_node = cst.Tuple([cst.Element(params[0], comma=cst.Comma())])
        else:
            params_node = cst.Tuple([cst.Element(p) for p in params])
        self.applied += 1
        return updated.with_changes(
            args=[
                updated.args[0].with_changes(
                    value=new_query, comma=cst.Comma(whitespace_after=cst.SimpleWhitespace(" "))
                ),
                cst.Arg(params_node),
            ]
        )


class YamlSafeLoad(_AtLine):
    """yaml.load(stream, Loader=X)  ->  yaml.safe_load(stream)"""

    def leave_Call(self, original: cst.Call, updated: cst.Call) -> cst.BaseExpression:
        func = updated.func
        if not (
            isinstance(func, cst.Attribute)
            and func.attr.value == "load"
            and isinstance(func.value, cst.Name)
            and func.value.value == "yaml"
            and self._on_line(original)
        ):
            return updated
        positional = [a for a in updated.args if a.keyword is None]
        if len(positional) != 1:
            self.note = "unexpected yaml.load arguments; needs a manual fix"
            return updated
        self.applied += 1
        return updated.with_changes(
            func=func.with_changes(attr=cst.Name("safe_load")),
            args=[positional[0].with_changes(comma=cst.MaybeSentinel.DEFAULT)],
        )


CODEMODS = {
    "PY-SQLI": ("sql-fstring-to-params", SqlFstringToParams),
    "PY-YAML": ("yaml-safe-load", YamlSafeLoad),
}


def apply_fix(path: str, rel: str, rule: str, line: int, sql_placeholder: str = "?") -> FixResult:
    if rule not in CODEMODS:
        return FixResult(False, f"No AST pattern exists for {rule}. A manual fix needs extra human review.")
    name, cls = CODEMODS[rule]
    with open(path, encoding="utf-8") as f:
        source = f.read()
    module = cst.parse_module(source)
    transformer = cls(line, sql_placeholder) if cls is SqlFstringToParams else cls(line)
    new_module = MetadataWrapper(module).visit(transformer)
    if not transformer.applied:
        return FixResult(False, f"Pattern {name} did not match at line {line}. {transformer.note}".strip())
    new_source = new_module.code
    with open(path, "w", encoding="utf-8") as f:
        f.write(new_source)
    diff = "".join(
        difflib.unified_diff(source.splitlines(True), new_source.splitlines(True), f"a/{rel}", f"b/{rel}")
    )
    return FixResult(True, f"Applied AST pattern {name} at {rel}:{line}.", diff)


def has_pattern(finding) -> bool:
    from .java_ast import JAVA_PATTERNS, normalize_rule

    if finding.language == "java":
        return normalize_rule(finding.rule) in JAVA_PATTERNS
    return finding.rule in CODEMODS


def apply_for_finding(repo_dir: str, finding, policy) -> FixResult:
    """Pick the AST pattern for this finding's language and rule."""
    import os

    if finding.language == "java":
        from . import java_ast

        return java_ast.apply(repo_dir, finding, policy.language("java").extra)
    if finding.language == "python":
        return apply_fix(os.path.join(repo_dir, finding.file), finding.file, finding.rule, finding.line,
                         policy.sql_placeholder)
    return FixResult(False, f"No AST patterns for {finding.language} yet. A manual fix needs extra human review.")
