"""Offline tests for SonarQube import, the Java AST fix, the Java validation flow and the DORA report."""

import asyncio
import io
import json
import os
import time

import pytest

from agentswarmguard import dora, gitops, java_ast, scanner
from agentswarmguard.config import Policy
from agentswarmguard.github_client import GitHubClient, LocalOutbox
from agentswarmguard.state import FindingState, RunContext
from agentswarmguard.tools import build_server, rule_count

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SONAR = os.path.join(ROOT, "tests", "fixtures", "sonarqube-webgoat-short.json")

HEADER = "/*\n * SPDX-License-Identifier: Apache-2.0\n */\n"
CONTROLLER = HEADER + """package com.acme.web;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

@Controller
public class RedirectController {

  @GetMapping("/go")
  public ModelAndView go(@RequestParam("url") String url) {
    // Intentionally vulnerable: no validation
    return new ModelAndView("redirect:" + url);
  }
}
"""
EXISTING_TEST = HEADER + """package com.acme.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class RedirectControllerTest {
  @Test
  void redirectsToSuppliedUrl() {
    assertThat(new RedirectController().go("https://attacker.example").getViewName())
        .isEqualTo("redirect:https://attacker.example");
  }
}
"""
SRC = "src/main/java/com/acme/web/RedirectController.java"
SINK_LINE = CONTROLLER.splitlines().index('    return new ModelAndView("redirect:" + url);') + 1
TEST = "src/test/java/com/acme/web/RedirectControllerTest.java"


def run(coro):
    return asyncio.run(coro)


def text(result):
    return result["content"][0]["text"]


# ---------- SonarQube import ----------

def test_sonar_import_of_the_webgoat_export():
    [f] = scanner.load_findings(SONAR)
    assert f.rule == "javasecurity:S5146" and f.language == "java" and f.source == "sonarqube"
    assert f.file == "src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java"
    assert (f.line, f.severity, f.cwe, f.effort_minutes) == (21, "critical", "CWE-601", 30)
    assert f.flow[0]["msg"].startswith("Source:") and f.flow[-1]["msg"].startswith("Sink:")
    assert f.created_at.startswith("2025-10-06") and f.external_key == "AZacUIWf8LuA_9mU5Mt4"


def test_sonar_type_filter_and_closed_issues():
    data = json.load(open(SONAR))
    assert scanner.load_findings(SONAR, types=["BUG"]) == []
    data["issues"][0]["status"] = "CLOSED"
    from agentswarmguard.sonar import parse_effort, parse_sonar
    assert parse_sonar(data) == []
    assert (parse_effort("1h30min"), parse_effort("2d"), parse_effort(None)) == (90, 960, None)


# ---------- Java AST ----------

@pytest.mark.parametrize(
    "code, sinks",
    [
        ('return new ModelAndView("redirect:" + url);', 1),
        ('return "redirect:" + base + url;', 1),
        ('response.sendRedirect(url);', 1),
        ('return new RedirectView(url);', 1),
        ('return new ModelAndView("redirect:" + "/home");', 0),
        ('return new ModelAndView("redirect:" + safeRedirectTarget(url));', 0),
        ('response.sendRedirect("/home");', 0),
    ],
)
def test_redirect_sink_detection(code, sinks):
    src = f"class A {{ Object m(String url, String base) {{ {code} }} }}".encode()
    assert len(java_ast.find_redirect_sinks(src)) == sinks


def test_java_fix_is_minimal_and_idempotent(tmp_path):
    p = tmp_path / "RedirectController.java"
    p.write_text(CONTROLLER)
    r = java_ast.fix_open_redirect(str(p), SRC, SINK_LINE)
    assert r.changed
    out = p.read_text()
    assert 'new ModelAndView("redirect:" + safeRedirectTarget(url))' in out
    assert "import java.net.URI;\nimport java.net.URISyntaxException;\nimport org.springframework" in out
    assert "Intentionally vulnerable" not in out and "Sonar S5146" in out
    assert out.count("private static String safeRedirectTarget") == 1
    assert r.test_path == "src/test/java/com/acme/web/RedirectControllerS5146Test.java"
    assert r.test_source.startswith(HEADER) and "controller.go(target).getViewName()" in r.test_source
    assert java_ast.count_findings(str(p), "javasecurity:S5146") == 0
    assert not java_ast.fix_open_redirect(str(p), SRC, SINK_LINE).changed  # nothing left to fix


# ---------- Java flow through the tools ----------

@pytest.fixture
def java_ctx(tmp_path):
    repo = tmp_path / "repo"
    for rel, body in ((SRC, CONTROLLER), (TEST, EXISTING_TEST)):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(body)
    gitops.init_local(str(repo))
    policy = Policy.load(os.path.join(ROOT, "policy.yaml"))
    # no Maven here: echo the selected tests instead of running them
    policy.languages["java"] = {**policy.languages["java"], "format_command": None,
                                "test_command": "echo selected {tests}"}
    out = tmp_path / "out"
    return RunContext(repo_dir=str(repo), out_dir=str(out), policy=policy, outbox=LocalOutbox(str(out)),
                      base_branch="main", repo_label="acme/demo")


def java_finding():
    [f] = scanner.load_findings(SONAR)
    f.file, f.line, f.end_line = SRC, SINK_LINE, SINK_LINE
    return f


def test_java_flow_flags_changed_existing_test(java_ctx):
    ctx = java_ctx
    f = java_finding()
    st = FindingState(finding=f, branch="agentswarmguard/s5146")
    gitops.prepare_branch(ctx.repo_dir, "main", st.branch)
    st.baseline_rule_count = rule_count(ctx, f)
    assert st.baseline_rule_count == 1
    _, tools = build_server(ctx, st)
    t = {x.name: x.handler for x in tools}

    out = text(run(t["apply_ast_fix"]({})))
    assert "java-open-redirect" in out and "RedirectControllerS5146Test.java" in out
    # the fixer updates the existing test that asserted the vulnerable behaviour
    path = os.path.join(ctx.repo_dir, TEST)
    open(path, "w").write(EXISTING_TEST.replace('"redirect:https://attacker.example"', '"redirect:/"'))
    doc = {"root_cause": "The url parameter went straight into a redirect.", "fix_summary": "Only same-site paths.",
           "why_this_fix": "An allowlist of relative paths.", "tests_added": "Five delta cases.",
           "residual_risk": "None."}
    run(t["write_fix_documentation"](doc))
    v = run(t["run_validation"]({}))
    assert v.get("is_error") and "existing tests changed but the documentation does not explain why" in text(v)
    run(t["write_fix_documentation"]({**doc, "existing_test_changes": "It asserted the open redirect."}))
    v = run(t["run_validation"]({}))
    assert not v.get("is_error"), text(v)
    assert "selected com/acme/web/*Test.java,com/acme/web/RedirectControllerS5146Test.java" in text(v) or \
           "selected com/acme/web/*Test.java" in text(v)
    assert st.existing_tests_changed == [TEST]
    assert st.delta_tests == ["src/test/java/com/acme/web/RedirectControllerS5146Test.java"]
    doc_text = open(os.path.join(ctx.repo_dir, "docs/security-fixes", f"{f.id}.md")).read()
    assert "AZacUIWf8LuA_9mU5Mt4" in doc_text and "Source: a user can craft" in doc_text
    assert "safeRedirectTarget(url)" in doc_text and "asserted the open redirect" in doc_text
    assert "Picked up" in text(run(t["open_pull_request"]({"title": "Validate redirect targets", "body": "Fixes S5146."}))) or st.pr_url
    pr = open(st.pr_url.replace("file://", "")).read()
    assert "behavior-change" in pr and "## Validation evidence" in pr


# ---------- GitHub: labels never lose a PR or an issue ----------

def test_label_failures_are_not_fatal(monkeypatch):
    import urllib.error

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    calls = []

    def fake(req, timeout=30):
        body = json.loads(req.data) if req.data else {}
        calls.append((req.full_url, body))
        if req.full_url.endswith("/labels") or (req.full_url.endswith("/issues") and body.get("labels")):
            raise urllib.error.HTTPError(req.full_url, 422, "Unprocessable", {}, io.BytesIO(b'{"message":"label"}'))
        if req.full_url.endswith("/pulls"):
            return Resp(b'{"number": 3, "html_url": "https://github.com/a/b/pull/3"}')
        return Resp(b'{"number": 4, "html_url": "https://github.com/a/b/issues/4"}')

    monkeypatch.setattr("urllib.request.urlopen", fake)
    gh = GitHubClient("t", "a/b")
    assert gh.create_pull("x", "main", "t", "b", ["agentswarmguard"]).endswith("/pull/3") and "labels" in gh.last_warning
    assert gh.create_issue("t", "b", ["agentswarmguard"]).endswith("/issues/4") and "without labels" in gh.last_warning


# ---------- DORA ----------

def test_dora_metrics():
    now = time.time()
    rows = [
        {"finding": "A", "file": "a.java:1", "severity": "critical", "outcome": "fixed_pr_opened", "outcome_text": "Fixed",
         "issues": [], "validation_runs": 2, "fix_attempts": 1, "cost_usd": 0.8, "seconds": 300,
         "started_at": now - 300, "pr_opened_at": now - 60, "created_at": "2025-10-06T13:57:15+0000",
         "effort_minutes": 30, "delta_tests": ["t"], "existing_tests_changed": ["e"]},
        {"finding": "B", "file": "b.py:2", "severity": "high", "outcome": "deferred_to_human", "outcome_text": "Handed over",
         "issues": [{"kind": "needs_human_fix", "url": "u"}], "validation_runs": 0, "fix_attempts": 0, "cost_usd": 0.2,
         "seconds": 60, "started_at": now - 60, "pr_opened_at": None, "created_at": None, "effort_minutes": None},
    ]
    policy = Policy.load(os.path.join(ROOT, "policy.yaml"))
    m = dora.compute(rows, policy, now - 400, now)
    assert m["dora"]["change_lead_time_minutes"]["median"] == 4.0
    assert m["dora"]["change_fail_rate"]["rate"] == 0.5
    assert m["dora"]["deployment_rework_rate"]["rate"] == 1.0
    assert m["dora"]["failed_deployment_recovery_time"]["vulnerability_open_days_median"] > 300
    assert m["effort"]["manual_total_minutes"] == 30 + 2 * 45
    assert m["effort"]["human_review_minutes"] == 15 + 10
    md = dora.render(m, rows, policy, "acme/demo")
    assert "Change lead time" in md and "Deployment rework rate" in md and "People's time saved" in md
