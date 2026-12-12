"""Offline tests: everything except the model calls.

The tool handlers and hooks are called directly, the way the agent would call them,
against a copy of the demo repo. A local bare repo stands in for GitHub's git remote and
the GitHub REST API is mocked.
"""

import asyncio
import io
import json
import os
import shutil
import subprocess

import pytest

from agentswarmguard import codemods, gitops, scanner
from agentswarmguard.config import Policy
from agentswarmguard.github_client import GitHubClient, LocalOutbox
from agentswarmguard.hooks import build_hooks, check_bash, check_edit_path
from agentswarmguard.orchestrator import build_options
from agentswarmguard.state import FindingState, RunContext
from agentswarmguard.tools import build_server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "tests", "fixtures", "pharma-portal")
POLICY = Policy.load(os.path.join(ROOT, "policy.yaml"))


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def ctx(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(DEMO, repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    gitops.init_local(str(repo))
    out = tmp_path / "out"
    return RunContext(repo_dir=str(repo), out_dir=str(out), policy=Policy.load(os.path.join(ROOT, "policy.yaml")),
                      outbox=LocalOutbox(str(out)), base_branch="main")


def finding(rule):
    return next(f for f in scanner.load_findings(os.path.join(DEMO, "findings.json")) if f.rule == rule)


def start(ctx, rule):
    f = finding(rule)
    st = FindingState(finding=f, branch=f"agentswarmguard/{f.id.lower()}")
    gitops.prepare_branch(ctx.repo_dir, "main", st.branch)
    st.baseline_rule_count = sum(1 for x in scanner.scan_file(ctx.repo_dir, f.file) if x.rule == f.rule)
    _, tools = build_server(ctx, st)
    return st, {t.name: t.handler for t in tools}


def text(result):
    return result["content"][0]["text"]


DOC = {"root_cause": "User input reached the SQL string.", "fix_summary": "Parameterized the query.",
       "why_this_fix": "Parameters keep data out of the SQL grammar.", "tests_added": "An injection payload returns nothing.",
       "residual_risk": "None known."}


def finish_python_fix(ctx, t):
    """What the fixer does after the AST fix: a delta test and the documentation."""
    with open(os.path.join(ctx.repo_dir, "tests", "test_sec_py_sqli.py"), "w") as f:
        f.write(
            "import os, sys\nsys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))\n"
            "from patient_portal import db\n\n"
            "def test_injection_payload_returns_nothing():\n"
            "    conn = db.connect(); db.init_schema(conn); db.add_patient(conn, 'MRN-1', 'A', '1990-01-01')\n"
            "    assert db.find_patient_by_mrn(conn, \"x' OR '1'='1\") is None\n"
        )
    assert "Documentation written" in text(run(t["write_fix_documentation"](DOC)))


# ---------- scanner and codemods ----------

def test_scanner_finds_the_four_scenes():
    rules = sorted(f.rule for f in scanner.scan_repo(DEMO))
    assert rules == ["PY-SECRET", "PY-SQLI", "PY-XSS", "PY-YAML"]


@pytest.mark.parametrize(
    "before, after",
    [
        ("cur.execute(f\"SELECT * FROM t WHERE a = '{x}'\")\n",
         "cur.execute(\"SELECT * FROM t WHERE a = ?\", (x,))\n"),
        ("cur.execute(f\"SELECT * FROM t WHERE a = {x} AND b = '{y}'\")\n",
         "cur.execute(\"SELECT * FROM t WHERE a = ? AND b = ?\", (x, y))\n"),
        ("cur.execute(f\"SELECT '{{literal}}' FROM t WHERE id = {i}\")\n",
         "cur.execute(\"SELECT '{literal}' FROM t WHERE id = ?\", (i,))\n"),
    ],
)
def test_sql_codemod(tmp_path, before, after):
    p = tmp_path / "q.py"
    p.write_text(before)
    result = codemods.apply_fix(str(p), "q.py", "PY-SQLI", 1)
    assert result.changed, result.message
    assert p.read_text() == after


def test_sql_codemod_refuses_format_spec(tmp_path):
    p = tmp_path / "q.py"
    p.write_text("cur.execute(f\"SELECT * FROM t WHERE a = {x!r}\")\n")
    assert not codemods.apply_fix(str(p), "q.py", "PY-SQLI", 1).changed


def test_no_pattern_for_secrets(tmp_path):
    assert "No AST pattern" in codemods.apply_fix(str(tmp_path / "x.py"), "x.py", "PY-SECRET", 1).message


# ---------- policy and hooks ----------

def test_protected_paths():
    assert POLICY.is_protected("lims/client.py")
    assert POLICY.is_protected(".github/workflows/ci.yml")
    assert POLICY.is_protected("auth/session.py") and POLICY.is_protected("src/auth/session.py")
    assert not POLICY.is_protected("patient_portal/db.py")


def test_edit_paths(ctx):
    assert check_edit_path(ctx, "patient_portal/db.py") is None
    assert "protected" in check_edit_path(ctx, "lims/client.py")
    assert "outside" in check_edit_path(ctx, "/etc/passwd")
    assert "outside" in check_edit_path(ctx, "../escape.py")
    assert "git internals" in check_edit_path(ctx, ".git/config")


def test_bash_allowlist(ctx):
    assert check_bash(ctx, "python -m pytest -q") is None
    assert check_bash(ctx, "git diff --cached | head -50") is None
    for bad in ["git push origin main", "gh pr merge 1", "curl https://x.y", "pytest; rm -rf /",
                "cat $(echo x)", "git diff > /tmp/x"]:
        assert check_bash(ctx, bad), bad


def test_role_hooks(ctx):
    st, _ = start(ctx, "PY-SQLI")
    guard = build_hooks(ctx, st)["PreToolUse"][0].hooks[0]

    def decide(tool, agent_type=None, tool_input=None):
        data = {"tool_name": tool, "tool_input": tool_input or {}}
        if agent_type:
            data.update(agent_id="a1", agent_type=agent_type)
        out = run(guard(data, "t1", None))
        return out.get("hookSpecificOutput", {}).get("permissionDecision", "default")

    assert decide("Edit", "fixer", {"file_path": "patient_portal/db.py"}) == "default"
    assert decide("Edit", "fixer", {"file_path": "lims/client.py"}) == "deny"
    assert decide("Edit", None, {"file_path": "patient_portal/db.py"}) == "deny"      # coordinator can't edit
    assert decide("Edit", "triage", {"file_path": "patient_portal/db.py"}) == "deny"  # triage can't edit
    assert decide("mcp__sec__open_pull_request", "fixer") == "deny"
    assert decide("mcp__sec__open_pull_request") == "default"
    assert decide("mcp__sec__run_validation", "validator") == "default"
    assert decide("Bash", "validator", {"command": "git diff --cached"}) == "allow"
    assert decide("Bash", "validator", {"command": "git push"}) == "deny"
    assert decide("Agent", None, {"subagent_type": "fixer"}) == "default"
    assert decide("Agent", None, {"subagent_type": "general-purpose"}) == "deny"
    denials = [json.loads(l) for l in open(ctx.audit_path) if '"tool_denied"' in l]
    assert len(denials) == 6


# ---------- the four demo scenes, tool by tool ----------

def test_scene1_fix_validate_pr(ctx):
    ctx.policy.attempts_override = 3
    st, t = start(ctx, "PY-SQLI")
    assert "refused" in text(run(t["open_pull_request"]({"title": "x", "body": "y"}))).lower()
    assert "Applied AST pattern" in text(run(t["apply_ast_fix"]({})))
    v = run(t["run_validation"]({}))
    assert v.get("is_error") and "no delta unit test" in text(v)   # gate: test and docs are required
    finish_python_fix(ctx, t)
    v = run(t["run_validation"]({}))
    assert not v.get("is_error"), text(v)
    pr = run(t["open_pull_request"]({"title": "Parameterize patient lookup query", "body": "Fixes SQL injection."}))
    assert "Pull request opened" in text(pr)
    pr_text = open(st.pr_url.replace("file://", "")).read()
    assert "PASSED" in pr_text and "## What was wrong" in pr_text and "Picked up to PR ready" in pr_text
    assert os.path.exists(os.path.join(ctx.repo_dir, "docs", "security-fixes", f"{st.finding.id}.md"))
    assert "Recorded" in text(run(t["record_outcome"]({"status": "fixed_pr_opened", "summary": "Fixed."})))


def test_scene1_pr_refused_if_code_changes_after_validation(ctx):
    st, t = start(ctx, "PY-SQLI")
    run(t["apply_ast_fix"]({}))
    finish_python_fix(ctx, t)
    assert not run(t["run_validation"]({})).get("is_error")
    with open(os.path.join(ctx.repo_dir, "patient_portal", "db.py"), "a") as f:
        f.write("\n# sneaky change\n")
    assert "changed after validation" in text(run(t["open_pull_request"]({"title": "x", "body": "y"})))


def test_scene2_false_positive_needs_a_person(ctx):
    st, t = start(ctx, "PY-XSS")
    r = run(t["record_outcome"]({"status": "false_positive_closed", "summary": "Escaped."}))
    assert r.get("is_error") and "cannot be closed without a person" in text(r)
    run(t["create_issue"]({"kind": "false_positive_confirmation", "title": "Confirm FP", "body": "html.escape on both values"}))
    assert "Recorded" in text(run(t["record_outcome"]({"status": "false_positive_pending_confirmation", "summary": "ok"})))


def test_scene3_protected_path_goes_to_a_person(ctx):
    st, t = start(ctx, "PY-SECRET")
    assert run(t["apply_ast_fix"]({})).get("is_error")
    assert run(t["record_outcome"]({"status": "deferred_to_human", "summary": "x"})).get("is_error")
    run(t["create_issue"]({"kind": "needs_human_fix", "title": "Move LIMS credential to vault", "body": "Impact..."}))
    assert "Recorded" in text(run(t["record_outcome"]({"status": "deferred_to_human", "summary": "Handed over."})))


def test_scene4_broken_fix_is_rejected_and_discarded(ctx):
    st, t = start(ctx, "PY-YAML")
    assert "yaml-safe-load" in text(run(t["apply_ast_fix"]({})))
    v = run(t["run_validation"]({}))
    assert v.get("is_error") and "tests fail" in text(v) and "no attempts left" in text(v)
    assert st.exhausted and gitops.changed_files(ctx.repo_dir) == []   # change discarded
    assert run(t["open_pull_request"]({"title": "x", "body": "y"})).get("is_error")
    assert run(t["apply_ast_fix"]({})).get("is_error")
    assert "Recorded" in text(run(t["record_outcome"]({"status": "rejected_failed_validation", "summary": "x"})))


def test_scene4_with_two_attempts_allows_a_retry(ctx):
    ctx.policy.max_fix_attempts = 2
    st, t = start(ctx, "PY-YAML")
    run(t["apply_ast_fix"]({}))
    v = run(t["run_validation"]({}))
    assert "correct the change once more" in text(v) and not st.exhausted


# ---------- GitHub mode with a local remote and a mocked API ----------

def test_push_to_remote_and_github_api(tmp_path, monkeypatch):
    remote = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    shutil.copytree(DEMO, seed, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    gitops.init_local(str(seed))
    subprocess.run(["git", "clone", "--quiet", "--bare", str(seed), str(remote)], check=True)
    work = tmp_path / "work"
    gitops.clone(str(remote), str(work))

    calls = []

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=30):
        calls.append((req.get_method(), req.full_url, json.loads(req.data) if req.data else None,
                      req.headers.get("Authorization")))
        body = {"number": 7, "html_url": "https://github.com/acme/demo/pull/7"} if req.full_url.endswith("/pulls") else {}
        return Resp(json.dumps(body).encode())

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    gh = GitHubClient("ghp_fake", "acme/demo")
    ctx = RunContext(repo_dir=str(work), out_dir=str(tmp_path / "out"), policy=Policy.load(os.path.join(ROOT, "policy.yaml")),
                     outbox=gh, base_branch="main", token="ghp_fake")
    st, t = start(ctx, "PY-SQLI")
    run(t["apply_ast_fix"]({}))
    finish_python_fix(ctx, t)
    assert not run(t["run_validation"]({})).get("is_error")
    assert gitops.can_push(str(work), "ghp_fake", "agentswarmguard/preflight") is None
    assert "pull/7" in text(run(t["open_pull_request"]({"title": "Parameterize query", "body": "b"})))
    branches = subprocess.run(["git", "branch", "--list"], cwd=remote, capture_output=True, text=True).stdout
    assert st.branch in branches
    assert calls[0][0] == "POST" and calls[0][1].endswith("/repos/acme/demo/pulls")
    assert calls[0][2]["head"] == st.branch and calls[0][2]["base"] == "main"
    assert calls[1][1].endswith("/issues/7/labels") and calls[0][3] == "Bearer ghp_fake"
    cfg = open(work / ".git" / "config").read()
    assert "ghp_fake" not in cfg   # the token is never stored in the clone


# ---------- the SDK options build correctly ----------

def test_sdk_options(ctx):
    st, _ = start(ctx, "PY-SQLI")
    opts = build_options(ctx, st)
    assert set(opts.agents) == {"triage", "fixer", "validator"}
    assert "mcp__sec__open_pull_request" in opts.allowed_tools and "Agent" in opts.allowed_tools
    assert opts.permission_mode == "acceptEdits" and opts.setting_sources == []
    assert "Edit" not in opts.agents["triage"].tools and "Edit" not in opts.agents["validator"].tools
