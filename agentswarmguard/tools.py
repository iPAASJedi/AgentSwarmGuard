"""In-process MCP tools the agents call. Each gate below is enforced in code."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import time

from claude_agent_sdk import create_sdk_mcp_server, tool

from . import codemods, fixdoc, gitops, java_ast, scanner
from .state import OUTCOMES, FindingState, RunContext

SERVER = "sec"


def tool_name(name: str) -> str:
    return f"mcp__{SERVER}__{name}"


def _ok(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}]}


def _err(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "is_error": True}


def rule_count(ctx: RunContext, finding) -> int | None:
    """How many findings of this rule the local rescan sees in the file, or None if not modelled."""
    if finding.language == "java":
        path = os.path.join(ctx.repo_dir, finding.file)
        return java_ast.count_findings(path, finding.rule) if os.path.exists(path) else 0
    if finding.language == "python" and finding.source == "demo-sast":
        return sum(1 for x in scanner.scan_file(ctx.repo_dir, finding.file) if x.rule == finding.rule)
    return None


def _snippet(ctx: RunContext, rel: str, line: int, radius: int = 12) -> str:
    try:
        with open(os.path.join(ctx.repo_dir, rel), encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return "(file not found)"
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    return "".join(f"{n:4d}{'>' if n == line else ' '} {lines[n - 1]}" for n in range(lo, hi + 1))


def _test_selection(ctx: RunContext, lang: str, changed: list[str]) -> str:
    """Tests to run: the delta tests plus existing tests next to the changed code (not the whole suite)."""
    if lang != "java":
        return ""
    packages = {os.path.dirname(p).removeprefix("src/main/java/") for p in changed
                if p.startswith("src/main/java/") and p.endswith(".java")}
    patterns = [f"{pkg}/*Test.java" for pkg in sorted(packages)]
    for path in changed:  # test files outside those packages are added one by one
        if path.startswith("src/test/java/") and path.endswith(".java"):
            rel = path.removeprefix("src/test/java/")
            if os.path.dirname(rel) not in packages:
                patterns.append(rel)
    return ",".join(patterns)


def _test_conventions(lang: str) -> str:
    if lang == "java":
        return ("JUnit 5 (org.junit.jupiter) with AssertJ, under src/test/java in the same package as the class, "
                "named <ClassName><RuleNumber>Test, e.g. FooControllerS5146Test. Copy the class's license header. "
                "Test only the changed behaviour, not the whole class.")
    return "pytest, under tests/, named test_sec_<rule>.py. Test only the changed behaviour."


def build_server(ctx: RunContext, st: FindingState):
    policy, f = ctx.policy, st.finding
    lang = policy.language(f.language if f.language in ("java", "python") else "python")
    docs_prefix = policy.docs_dir.rstrip("/") + "/"
    not_code = tuple(lang.test_dirs) + (docs_prefix,)

    @tool("get_finding", "Get the scanner finding being worked on, the code around it, its taint flow, and the policy that applies.", {})
    async def get_finding(args):
        info = {
            **f.to_dict(),
            "protected_path": policy.is_protected(f.file),
            "dismissal_needs_human_confirmation": f.severity in policy.human_confirm_dismissal_severities,
            "ast_pattern_available": codemods.has_pattern(f),
            "fix_attempts_used": st.attempts,
            "max_fix_attempts": lang.max_fix_attempts,
            "delta_test_conventions": _test_conventions(f.language),
            "documentation_file": fixdoc.doc_rel_path(policy.docs_dir, f.id),
            "triage_guidance": policy.triage_guidance,
        }
        return _ok(json.dumps(info, indent=2) + "\n\nCode:\n" + _snippet(ctx, f.file, f.line))

    @tool("scan_file", "Run the local scanner check on one file and list its findings.", {"path": str})
    async def scan_file(args):
        rel = os.path.normpath(args["path"]).replace(os.sep, "/")
        if rel.startswith(".."):
            return _err("Path must be inside the repository.")
        if rel.endswith(".java"):
            n = java_ast.count_findings(os.path.join(ctx.repo_dir, rel), "java:S5146")
            return _ok(f"{n} unvalidated redirect sink(s) (java:S5146). Other Java rules need SonarQube itself.")
        rows = [x.to_dict() for x in scanner.scan_file(ctx.repo_dir, rel)]
        return _ok(json.dumps(rows, indent=2) if rows else "No findings in this file.")

    @tool(
        "apply_ast_fix",
        "Apply the known-safe AST pattern for this finding's rule. Prefer this over a manual edit. "
        "For some rules it also writes a delta unit test.",
        {},
    )
    async def apply_ast_fix(args):
        if st.exhausted:
            return _err("No fix attempts left: the validator has already rejected this finding.")
        if policy.is_protected(f.file):
            return _err(f"{f.file} is a protected path. Hand this finding to a person.")
        result = codemods.apply_for_finding(ctx.repo_dir, f, policy)
        ctx.audit("ast_fix", finding=f.id, changed=result.changed, message=result.message)
        if not result.changed:
            return _err(result.message)
        st.fix_method = "ast:" + result.message.split("pattern ", 1)[1].split(" ", 1)[0]
        text = f"{result.message}\n\n{result.diff}"
        if result.test_path and result.test_source:
            full = os.path.join(ctx.repo_dir, result.test_path)
            if not os.path.exists(full):
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as fh:
                    fh.write(result.test_source)
                text += f"\n\nWrote delta test {result.test_path} (review it; keep it focused on the change):\n{result.test_source}"
        return _ok(text)

    @tool(
        "write_fix_documentation",
        "Write the fix documentation file that is committed with the change and used as the PR body. "
        "Call after the fix and its delta test exist, before validation. Plain language for a reviewer.",
        {
            "type": "object",
            "properties": {
                "root_cause": {"type": "string", "description": "What was wrong and how it could be exploited."},
                "fix_summary": {"type": "string", "description": "What changed, in two to four sentences."},
                "why_this_fix": {"type": "string", "description": "Why this approach, and alternatives rejected."},
                "tests_added": {"type": "string", "description": "What each delta test proves."},
                "existing_test_changes": {"type": "string", "description": "Each existing test changed and why; empty if none."},
                "residual_risk": {"type": "string", "description": "What this fix does not cover; follow-ups."},
            },
            "required": ["root_cause", "fix_summary", "why_this_fix", "tests_added", "residual_risk"],
        },
    )
    async def write_fix_documentation(args):
        rows = gitops.name_status(ctx.repo_dir)
        st.delta_tests = [p for s, p in rows if s == "A" and p.startswith(tuple(lang.test_dirs))]
        st.existing_tests_changed = [p for s, p in rows if s in "MD" and p.startswith(tuple(lang.test_dirs))]
        if not any(not p.startswith(not_code) for _, p in rows):
            return _err("There is no code change to document yet.")
        st.fix_method = st.fix_method or "manual"
        st.doc_fields = {k: str(v) for k, v in args.items()}
        rel = fixdoc.doc_rel_path(policy.docs_dir, f.id)
        full = os.path.join(ctx.repo_dir, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(fixdoc.render(f, st.doc_fields, st.fix_method, gitops.code_diff(ctx.repo_dir, not_code),
                                   st.delta_tests, st.existing_tests_changed))
        st.doc_path = rel
        ctx.audit("documentation", finding=f.id, path=rel)
        note = ""
        if st.existing_tests_changed and not st.doc_fields.get("existing_test_changes", "").strip():
            note = "\nExisting tests were changed: call this tool again with existing_test_changes explained."
        return _ok(f"Documentation written to {rel}.{note}")

    @tool(
        "run_validation",
        "Validate the current change: protected paths, change size, formatting, the delta tests plus the "
        "existing tests next to the changed code, and a rescan that proves the finding is gone. Records the "
        "result; a pull request can only be opened for a change that passed.",
        {},
    )
    async def run_validation(args):
        if st.exhausted:
            return _err("No fix attempts left: this finding is already rejected.")
        st.validation_runs += 1
        problems, evidence = [], []
        rows = gitops.name_status(ctx.repo_dir)
        files = [p for _, p in rows]
        if not any(not p.startswith(not_code) for p in files):
            return _err("There is no code change to validate.")
        protected = [p for p in files if policy.is_protected(p)]
        if protected:
            problems.append(f"changes touch protected paths: {', '.join(protected)}")
        st.delta_tests = [p for s, p in rows if s == "A" and p.startswith(tuple(lang.test_dirs))]
        st.existing_tests_changed = [p for s, p in rows if s in "MD" and p.startswith(tuple(lang.test_dirs))]
        if not st.delta_tests:
            problems.append("no delta unit test was added for the fix")
        if not st.doc_path:
            problems.append("the fix documentation has not been written (write_fix_documentation)")
        elif st.existing_tests_changed and not st.doc_fields.get("existing_test_changes", "").strip():
            problems.append("existing tests changed but the documentation does not explain why")
        if lang.format_command:
            started = time.time()
            # format only the files this change touches, never the rest of the repository
            regex = ",".join(".*" + re.escape(p) for p in files if os.path.exists(os.path.join(ctx.repo_dir, p)))
            fmt = lang.format_command.replace("{files}", shlex.quote(regex))
            proc = subprocess.run(fmt, shell=True, cwd=ctx.repo_dir, capture_output=True,
                                  text=True, timeout=lang.test_timeout_seconds)
            evidence.append(f"Formatting (`{fmt}`) exit {proc.returncode} in {time.time() - started:.0f}s")
            if proc.returncode != 0:
                problems.append("the formatting step failed: " + (proc.stdout + proc.stderr).strip()[-300:])
        if st.doc_path:
            fixdoc.refresh_diff(os.path.join(ctx.repo_dir, st.doc_path), gitops.code_diff(ctx.repo_dir, not_code))
        size = gitops.diff_size(ctx.repo_dir, not_code)
        evidence.append(f"Changed files: {', '.join(files)} ({size} lines changed outside tests and docs)")
        if size > lang.max_diff_lines:
            problems.append(f"change is {size} lines; the limit is {lang.max_diff_lines}")
        selection = _test_selection(ctx, f.language, files)
        command = lang.test_command.replace("{tests}", shlex.quote(selection) if selection else "")
        try:
            started = time.time()
            proc = subprocess.run(command, shell=True, cwd=ctx.repo_dir, capture_output=True, text=True,
                                  timeout=lang.test_timeout_seconds)
            tail = (proc.stdout + proc.stderr).strip().splitlines()[-25:]
            evidence.append(f"Tests (`{command}`) exit code {proc.returncode} in {time.time() - started:.0f}s:\n" + "\n".join(tail))
            if proc.returncode != 0:
                problems.append("tests fail")
        except subprocess.TimeoutExpired:
            problems.append(f"tests timed out after {lang.test_timeout_seconds}s")
        remaining = rule_count(ctx, f)
        if remaining is None:
            evidence.append(f"Rescan: {f.rule} is not modelled locally; SonarQube re-analysis of the branch confirms it.")
        else:
            evidence.append(f"Rescan: {remaining} {f.rule} finding(s) left in {f.file} (was {st.baseline_rule_count})")
            if remaining >= st.baseline_rule_count:
                problems.append("the rescan still reports this finding")
        if st.existing_tests_changed:
            evidence.append("Existing tests changed (flagged for reviewer): " + ", ".join(st.existing_tests_changed))

        if not problems:
            st.validated_hash = gitops.diff_hash(ctx.repo_dir)
            st.last_validation = "PASSED\n" + "\n".join(evidence)
            ctx.audit("validation", finding=f.id, passed=True, tests=selection or lang.test_command)
            return _ok(st.last_validation)

        st.attempts += 1
        st.validated_hash = None
        st.last_validation = "FAILED: " + "; ".join(problems) + "\n" + "\n".join(evidence)
        text = st.last_validation
        if st.attempts >= lang.max_fix_attempts:
            st.exhausted = True
            gitops.discard_changes(ctx.repo_dir)
            st.doc_path = None
            text += (
                f"\n\nAttempt {st.attempts} of {lang.max_fix_attempts}: no attempts left. The change has been "
                "discarded. Record the outcome rejected_failed_validation and raise a needs_human_fix issue."
            )
        else:
            text += f"\n\nAttempt {st.attempts} of {lang.max_fix_attempts}: the fixer may correct the change once more."
        ctx.audit("validation", finding=f.id, passed=False, problems=problems, exhausted=st.exhausted)
        return _err(text)

    @tool(
        "open_pull_request",
        "Commit the validated change (code, delta tests, documentation), push the branch and open a pull "
        "request. Refused unless the exact current change passed run_validation. Never merges.",
        {"title": str, "body": str},
    )
    async def open_pull_request(args):
        if st.pr_url:
            return _err(f"A pull request is already open: {st.pr_url}")
        if not st.validated_hash:
            return _err("Refused: this change has not passed run_validation.")
        if gitops.diff_hash(ctx.repo_dir) != st.validated_hash:
            return _err("Refused: the code changed after validation. Run run_validation again.")
        title = args["title"].strip()[:120] or f"Fix {f.rule} in {f.file}"
        sha = gitops.commit_all(ctx.repo_dir, f"fix(security): {title}\n\nFinding: {f.id} ({f.rule}, {f.cwe})")
        if ctx.token:
            try:
                gitops.push(ctx.repo_dir, st.branch, ctx.token)
            except gitops.GitError as e:
                gitops.undo_last_commit(ctx.repo_dir)
                ctx.audit("github_error", finding=f.id, step="push", error=str(e))
                return _err(f"Push failed, nothing was opened: {e}. The token needs Contents: Read and write on this repository.")
        st.pr_opened_at = time.time()
        minutes = (st.pr_opened_at - st.started_at) / 60
        doc = ""
        if st.doc_path and os.path.exists(os.path.join(ctx.repo_dir, st.doc_path)):
            with open(os.path.join(ctx.repo_dir, st.doc_path), encoding="utf-8") as fh:
                doc = fh.read()
        body = (
            f"{args['body'].strip()}\n\n{doc}\n---\n## Validation evidence\n```\n{st.last_validation}\n```\n"
            f"## Delivery\nPicked up to PR ready: {minutes:.1f} min · fix attempts: {st.attempts + 1} · "
            f"scanner effort estimate: {f.effort_minutes if f.effort_minutes is not None else 'n/a'} min · "
            f"commit `{sha[:10]}`. A person must review and merge this change."
        )
        labels = ctx.policy.label("pull_request") + (["behavior-change"] if st.existing_tests_changed else [])
        try:
            st.pr_url = ctx.outbox.create_pull(st.branch, ctx.base_branch, title, body, labels)
        except Exception as e:  # noqa: BLE001 - report any GitHub failure to the agent and the audit log
            ctx.audit("github_error", finding=f.id, step="create_pull", error=str(e))
            return _err(f"The branch was pushed but the pull request could not be opened: {e}. "
                        "The token needs Pull requests: Read and write.")
        if getattr(ctx.outbox, "last_warning", None):
            st.warnings.append(ctx.outbox.last_warning)
        ctx.audit("pull_request", finding=f.id, url=st.pr_url, commit=sha, minutes=round(minutes, 1))
        return _ok(f"Pull request opened: {st.pr_url}" + (f" ({st.warnings[-1]})" if st.warnings else ""))

    @tool(
        "create_issue",
        "Raise an issue for a person. kind is 'false_positive_confirmation' (ask a person to confirm a "
        "dismissal, with evidence) or 'needs_human_fix' (impact analysis and a recommended path).",
        {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["false_positive_confirmation", "needs_human_fix"]},
                "title": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["kind", "title", "body"],
        },
    )
    async def create_issue(args):
        if len(st.issues) >= 2:
            return _err("Issue limit for this finding reached.")
        kind = args["kind"]
        labels = policy.label("false_positive" if kind == "false_positive_confirmation" else "needs_human")
        body = (
            f"{args['body'].strip()}\n\n---\n**Finding:** `{f.id}` · {f.rule} · {f.cwe} · severity "
            f"{f.severity} · `{f.file}:{f.line}`\n\nRaised by AgentSwarmGuard. No code was changed."
        )
        try:
            url = ctx.outbox.create_issue(args["title"].strip()[:120], body, labels)
        except Exception as e:  # noqa: BLE001
            ctx.audit("github_error", finding=f.id, step="create_issue", error=str(e))
            return _err(f"The issue could not be created: {e}. The token needs Issues: Read and write, "
                        "and Issues must be enabled on the repository.")
        if getattr(ctx.outbox, "last_warning", None):
            st.warnings.append(ctx.outbox.last_warning)
        st.issues.append({"kind": kind, "url": url})
        ctx.audit("issue", finding=f.id, kind=kind, url=url)
        return _ok(f"Issue created: {url}")

    @tool(
        "record_outcome",
        "Record the final outcome for this finding. Call exactly once, last.",
        {
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": sorted(OUTCOMES)},
                "summary": {"type": "string"},
            },
            "required": ["status", "summary"],
        },
    )
    async def record_outcome(args):
        status = args["status"]
        needs = {
            "fixed_pr_opened": (bool(st.pr_url), "open a pull request first"),
            "false_positive_pending_confirmation": (
                "false_positive_confirmation" in st.issue_kinds(), "raise a false_positive_confirmation issue first"),
            "false_positive_closed": (
                f.severity not in policy.human_confirm_dismissal_severities,
                f"a {f.severity} finding cannot be closed without a person; raise a confirmation issue"),
            "deferred_to_human": ("needs_human_fix" in st.issue_kinds(), "raise a needs_human_fix issue first"),
            "rejected_failed_validation": (st.exhausted, "only the validator can reject a fix"),
        }
        ok, why = needs[status]
        if not ok:
            return _err(f"Cannot record {status}: {why}.")
        if st.outcome:
            return _err(f"Outcome already recorded: {st.outcome}")
        st.outcome, st.summary = status, args["summary"].strip()
        ctx.audit("outcome", finding=f.id, status=status, summary=st.summary)
        return _ok(f"Recorded: {OUTCOMES[status]}")

    tools = [get_finding, scan_file, apply_ast_fix, write_fix_documentation, run_validation,
             open_pull_request, create_issue, record_outcome]
    return create_sdk_mcp_server(SERVER, tools=tools), tools
