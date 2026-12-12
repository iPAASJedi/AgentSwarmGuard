"""Java AST fixes with tree-sitter.

The file is parsed into a syntax tree, the exact sink node SonarQube reported is located by
line and column, and the edit replaces only that node's text. Everything else in the file is
left byte-for-byte as it was, so the diff a reviewer sees is just the fix. Like the Python
codemods, the model never writes these edits; it only decides to call them.

Patterns:
  java:S5146  open redirect (CWE-601)
      "redirect:" + userValue        ->  "redirect:" + safeRedirectTarget(userValue)
      response.sendRedirect(value)   ->  response.sendRedirect(safeRedirectTarget(value))
      new RedirectView(value)        ->  new RedirectView(safeRedirectTarget(value))
    plus a private same-site-only validator and, where the controller allows it, a JUnit
    delta test that covers only the changed behaviour.
"""

from __future__ import annotations

import difflib
import os
from dataclasses import dataclass

HELPER = "safeRedirectTarget"
FALLBACK_CONSTANT = "SAFE_REDIRECT_FALLBACK"

_parser = None


def _parse(src: bytes):
    global _parser
    if _parser is None:
        import tree_sitter
        import tree_sitter_java

        _parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_java.language()))
    return _parser.parse(src)


def _text(node) -> str:
    return node.text.decode("utf-8")


def _walk(node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _ancestor(node, *types):
    while node is not None and node.type not in types:
        node = node.parent
    return node


def _is_literal(node) -> bool:
    if node.type in ("string_literal", "character_literal", "decimal_integer_literal", "null_literal"):
        return True
    if node.type == "binary_expression":
        return all(_is_literal(c) for c in (node.child_by_field_name("left"), node.child_by_field_name("right")))
    return node.type == "parenthesized_expression" and all(_is_literal(c) for c in node.named_children)


def _wrapped(node) -> bool:
    if node.type == "method_invocation":
        name = node.child_by_field_name("name")
        return name is not None and _text(name) == HELPER
    return False


@dataclass
class Sink:
    kind: str  # "redirect-concat" | "send-redirect" | "redirect-view"
    start: int  # byte span of the user-controlled part to wrap
    end: int
    line: int  # 1-based
    anchor: object  # a node inside the enclosing method


def find_redirect_sinks(src: bytes) -> list[Sink]:
    """Unsafe redirect sinks: a non-literal value reaching a redirect without validation."""
    tree = _parse(src)
    sinks: list[Sink] = []
    for node in _walk(tree.root_node):
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator")) == "+":
            parent = node.parent
            if parent is not None and parent.type == "binary_expression" and parent.child_by_field_name("left") == node:
                continue  # only look at the top of a + chain
            leftmost = node
            while leftmost.type == "binary_expression":
                leftmost = leftmost.child_by_field_name("left")
            if leftmost.type != "string_literal" or not _text(leftmost).startswith('"redirect:'):
                continue
            first_join = leftmost.parent  # the binary expression whose left is the literal
            rest = [first_join.child_by_field_name("right")]
            n = first_join
            while n != node:
                n = n.parent
                rest.append(n.child_by_field_name("right"))
            if all(_is_literal(r) for r in rest) or (len(rest) == 1 and _wrapped(rest[0])):
                continue
            sinks.append(Sink("redirect-concat", rest[0].start_byte, rest[-1].end_byte, node.start_point[0] + 1, node))
        elif node.type == "method_invocation" and _text(node.child_by_field_name("name")) == "sendRedirect":
            args = node.child_by_field_name("arguments").named_children
            if args and not _is_literal(args[0]) and not _wrapped(args[0]):
                sinks.append(Sink("send-redirect", args[0].start_byte, args[0].end_byte, node.start_point[0] + 1, node))
        elif node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            if type_node is not None and _text(type_node).split(".")[-1] == "RedirectView":
                args = node.child_by_field_name("arguments").named_children
                if args and not _is_literal(args[0]) and not _wrapped(args[0]):
                    sinks.append(Sink("redirect-view", args[0].start_byte, args[0].end_byte, node.start_point[0] + 1, node))
    return sinks


def count_findings(path: str, rule: str) -> int | None:
    """Rescan support: how many sinks of this rule remain, or None if the rule is not modelled."""
    if normalize_rule(rule) != "java:S5146":
        return None
    with open(path, "rb") as f:
        return len(find_redirect_sinks(f.read()))


def normalize_rule(rule: str) -> str:
    repo, _, number = rule.partition(":")
    if not number:
        return rule
    return f"java:{number}" if repo in ("java", "javasecurity", "squid", "javabugs") else rule


def _helper_source(fallback: str) -> tuple[str, str]:
    constant = f'\n  private static final String {FALLBACK_CONSTANT} = "{fallback}";'
    method = f'''
  /**
   * Returns the target only if it is a same-site relative path, otherwise a safe default.
   *
   * <p>Rejects absolute URLs, protocol-relative URLs, backslashes and control characters, so a
   * user-supplied value cannot send the browser to another site (Sonar S5146, CWE-601).
   */
  private static String {HELPER}(String target) {{
    if (target == null || !target.startsWith("/") || target.startsWith("//")) {{
      return {FALLBACK_CONSTANT};
    }}
    for (int i = 0; i < target.length(); i++) {{
      char c = target.charAt(i);
      if (c == '\\\\' || Character.isISOControl(c)) {{
        return {FALLBACK_CONSTANT};
      }}
    }}
    try {{
      URI uri = new URI(target);
      if (uri.isAbsolute() || uri.getRawAuthority() != null) {{
        return {FALLBACK_CONSTANT};
      }}
    }} catch (URISyntaxException e) {{
      return {FALLBACK_CONSTANT};
    }}
    return target;
  }}
'''
    return constant, method


def _import_edits(root, src: bytes, needed: list[str]) -> list[tuple[int, int, bytes]]:
    imports = [n for n in root.named_children if n.type == "import_declaration"]
    regular = [n for n in imports if not any(c.type == "static" for c in n.children)]

    def name_of(n):
        return _text(n).removeprefix("import").strip().rstrip(";").strip()

    names = {name_of(n) for n in imports}
    by_position: dict[int, list[str]] = {}
    for name in sorted(needed):
        if name in names or f"{name.rsplit('.', 1)[0]}.*" in names:
            continue
        later = [n for n in regular if name_of(n) > name]
        if later:
            by_position.setdefault(later[0].start_byte, []).append(name)
        elif regular:
            by_position.setdefault(-regular[-1].end_byte, []).append(name)  # negative: append after
        else:
            pkg = next((n for n in root.named_children if n.type == "package_declaration"), None)
            by_position.setdefault(-(pkg.end_byte if pkg else 0) - 10**9, []).append(name)
    edits = []
    for pos, group in by_position.items():
        if pos >= 0:
            edits.append((pos, pos, "".join(f"import {n};\n" for n in group).encode()))
        elif pos > -10**9:
            edits.append((-pos, -pos, "".join(f"\nimport {n};" for n in group).encode()))
        else:
            at = -pos - 10**9
            edits.append((at, at, ("\n" + "".join(f"\nimport {n};" for n in group)).encode()))
    return edits


def _header(root) -> str:
    first = root.children[0] if root.children else None
    return _text(first) + "\n" if first is not None and first.type == "block_comment" else ""


def _delta_test(root, sink: Sink, fallback: str) -> tuple[str, str] | None:
    """A JUnit 5 test covering only the changed behaviour, for a controller method we can call."""
    if sink.kind != "redirect-concat":
        return None
    method = _ancestor(sink.anchor, "method_declaration")
    cls = _ancestor(sink.anchor, "class_declaration")
    pkg = next((n for n in root.named_children if n.type == "package_declaration"), None)
    if not (method and cls and pkg):
        return None
    params = [p for p in method.child_by_field_name("parameters").named_children if p.type == "formal_parameter"]
    if len(params) != 1 or _text(params[0].child_by_field_name("type")) != "String":
        return None
    modifiers = next((c for c in method.children if c.type == "modifiers"), None)
    if modifiers is not None and "private" in _text(modifiers).split():
        return None
    ctors = [n for n in _walk(cls.child_by_field_name("body")) if n.type == "constructor_declaration"]
    if ctors and not any(not c.child_by_field_name("parameters").named_children for c in ctors):
        return None
    returns = _text(method.child_by_field_name("type"))
    accessor = {"ModelAndView": ".getViewName()", "String": ""}.get(returns)
    if accessor is None:
        return None

    package = _text(pkg).removeprefix("package").strip().rstrip(";").strip()
    class_name = _text(cls.child_by_field_name("name"))
    method_name = _text(method.child_by_field_name("name"))
    test_class = f"{class_name}S5146Test"
    fallback_view = f"redirect:{fallback}"
    cases = [
        ("externalAbsoluteUrlFallsBackToSafeDefault", "https://attacker.example", fallback_view),
        ("protocolRelativeUrlFallsBackToSafeDefault", "//attacker.example", fallback_view),
        ("backslashTrickFallsBackToSafeDefault", "/\\\\attacker.example", fallback_view),
        ("javascriptSchemeFallsBackToSafeDefault", "javascript:alert(1)", fallback_view),
        ("sameSiteRelativePathIsKept", "/dashboard?tab=2", "redirect:/dashboard?tab=2"),
    ]
    tests = "".join(
        f'''
  @Test
  void {name}() {{
    assertThat(redirectFor("{value}")).isEqualTo("{expected}");
  }}
'''
        for name, value, expected in cases
    )
    source = f'''{_header(root)}package {package};

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Delta tests for the open redirect fix (Sonar S5146) in {{@link {class_name}#{method_name}}}. */
class {test_class} {{

  private final {class_name} controller = new {class_name}();
{tests}
  private String redirectFor(String target) {{
    return controller.{method_name}(target){accessor};
  }}
}}
'''
    return f"src/test/java/{package.replace('.', '/')}/{test_class}.java", source


def fix_open_redirect(path: str, rel: str, line: int, end_line: int | None = None, fallback: str = "/"):
    from .codemods import FixResult

    with open(path, "rb") as f:
        src = f.read()
    sinks = [s for s in find_redirect_sinks(src) if line <= s.line <= (end_line or line)]
    if not sinks:
        return FixResult(False, f"Pattern java-open-redirect did not match at line {line}: no unvalidated redirect sink there.")
    sink = sinks[0]
    root = _parse(src).root_node
    cls = _ancestor(sink.anchor, "class_declaration")
    body = cls.child_by_field_name("body")
    has_helper = any(
        n.type == "method_declaration" and _text(n.child_by_field_name("name")) == HELPER for n in _walk(body)
    )
    edits = [(sink.start, sink.end, f"{HELPER}({src[sink.start:sink.end].decode()})".encode())]
    if not has_helper:
        constant, method = _helper_source(fallback)
        follows_blank_line = src[body.start_byte + 1 : body.start_byte + 3] == b"\n\n"
        constant_text = constant if follows_blank_line else constant + "\n"
        edits.append((body.start_byte + 1, body.start_byte + 1, constant_text.encode()))
        edits.append((body.end_byte - 1, body.end_byte - 1, method.encode()))
        edits += _import_edits(root, src, ["java.net.URI", "java.net.URISyntaxException"])
    # a comment right above the sink that calls the code vulnerable is no longer true
    statement = _ancestor(sink.anchor, "return_statement", "expression_statement", "local_variable_declaration")
    comment = statement.prev_sibling if statement is not None else None
    if comment is not None and comment.type == "line_comment" and "vulnerab" in _text(comment).lower():
        edits.append((comment.start_byte, comment.end_byte,
                      b"// Only same-site relative paths may be redirected to (Sonar S5146, CWE-601)"))
    new = src
    for start, end, text in sorted(edits, key=lambda e: (e[0], e[1]), reverse=True):
        new = new[:start] + text + new[end:]
    with open(path, "wb") as f:
        f.write(new)
    old_s, new_s = src.decode(), new.decode()
    diff = "".join(difflib.unified_diff(old_s.splitlines(True), new_s.splitlines(True), f"a/{rel}", f"b/{rel}"))
    test = _delta_test(root, sink, fallback)
    return FixResult(
        True,
        f"Applied AST pattern java-open-redirect ({sink.kind}) at {rel}:{sink.line}.",
        diff,
        test_path=test[0] if test else None,
        test_source=test[1] if test else None,
    )


def apply(repo_dir: str, finding, java_settings: dict):
    from .codemods import FixResult

    if normalize_rule(finding.rule) == "java:S5146":
        return fix_open_redirect(
            os.path.join(repo_dir, finding.file), finding.file, finding.line, finding.end_line,
            java_settings.get("redirect_fallback", "/"),
        )
    return FixResult(False, f"No Java AST pattern exists for {finding.rule}. A manual fix needs extra human review.")


JAVA_PATTERNS = {"java:S5146": "java-open-redirect"}
