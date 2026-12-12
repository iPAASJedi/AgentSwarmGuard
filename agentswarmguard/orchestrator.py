"""Runs the agent once per finding: a deterministic loop around agentic steps."""

from __future__ import annotations

import json
import os
import time

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ClaudeSDKClient,
    ResultMessage,
    TextBlock,
    ToolUseBlock,
)

from . import dora, gitops, prompts, scanner
from .hooks import build_hooks
from .state import OUTCOMES, FindingState, RunContext
from .tools import build_server, rule_count, tool_name

SEC_TOOLS = ["get_finding", "scan_file", "apply_ast_fix", "write_fix_documentation", "run_validation",
             "open_pull_request", "create_issue", "record_outcome"]


def build_options(ctx: RunContext, st: FindingState) -> ClaudeAgentOptions:
    server, _ = build_server(ctx, st)
    return ClaudeAgentOptions(
        system_prompt={"type": "preset", "preset": "claude_code", "append": prompts.COORDINATOR},
        mcp_servers={"sec": server},
        agents=prompts.subagents(),
        allowed_tools=["Read", "Grep", "Glob", "Edit", "Write", "Agent", *[tool_name(t) for t in SEC_TOOLS]],
        disallowed_tools=["WebFetch", "WebSearch", "NotebookEdit"],
        hooks=build_hooks(ctx, st),
        permission_mode="acceptEdits",
        cwd=ctx.repo_dir,
        setting_sources=[],  # ignore the machine's own Claude settings: the run is self-contained
        max_turns=ctx.policy.max_turns,
        max_budget_usd=ctx.policy.max_budget_usd_per_finding,
        model=ctx.model,
    )


def _say(prefix: str, text: str) -> None:
    for line in text.strip().splitlines()[:6]:
        print(f"  {prefix} {line[:160]}")


async def run_finding(ctx: RunContext, finding: scanner.Finding) -> dict:
    st = FindingState(finding=finding, branch=f"{ctx.policy.branch_prefix}{finding.id.lower()}")
    gitops.prepare_branch(ctx.repo_dir, ctx.base_branch, st.branch)
    st.baseline_rule_count = rule_count(ctx, finding) or 0
    ctx.audit("finding_start", finding=finding.id, branch=st.branch)
    print(f"\n=== {finding.id}  {finding.severity.upper()}  {finding.message}  ({finding.file}:{finding.line})")

    started, result = time.time(), None
    st.started_at = started
    async with ClaudeSDKClient(options=build_options(ctx, st)) as client:
        await client.query(prompts.finding_prompt(finding, ctx.policy))
        async for msg in client.receive_response():
            if isinstance(msg, AssistantMessage):
                who = "sub" if msg.parent_tool_use_id else "main"
                for block in msg.content:
                    if isinstance(block, ToolUseBlock):
                        detail = block.input.get("subagent_type") or block.input.get("file_path") or block.input.get("command") or ""
                        print(f"  [{who}] -> {block.name.replace('mcp__sec__', '')} {str(detail)[:100]}")
                    elif isinstance(block, TextBlock) and who == "main":
                        _say("[main]", block.text)
            elif isinstance(msg, ResultMessage):
                result = msg

    if st.outcome is None:
        st.outcome = "incomplete"
        if result is not None and result.is_error:
            st.summary = f"Agent error ({result.subtype}): {(result.result or '')[:300]}"
        else:
            st.summary = "The agent stopped before recording an outcome (turn or budget limit)."
        if not st.pr_url:
            gitops.discard_changes(ctx.repo_dir)
    row = {
        "finding": finding.id,
        "rule": finding.rule,
        "severity": finding.severity,
        "file": f"{finding.file}:{finding.line}",
        "outcome": st.outcome,
        "outcome_text": OUTCOMES.get(st.outcome, "Incomplete"),
        "summary": st.summary,
        "pull_request": st.pr_url,
        "issues": st.issues,
        "fix_attempts": st.attempts,
        "validation_runs": st.validation_runs,
        "cost_usd": round(result.total_cost_usd or 0, 4) if result else None,
        "turns": result.num_turns if result else None,
        "seconds": round(time.time() - started, 1),
        "language": finding.language,
        "source": finding.source,
        "external_key": finding.external_key,
        "effort_minutes": finding.effort_minutes,
        "created_at": finding.created_at,
        "started_at": st.started_at,
        "pr_opened_at": st.pr_opened_at,
        "fix_method": st.fix_method,
        "delta_tests": st.delta_tests,
        "existing_tests_changed": st.existing_tests_changed,
        "doc_path": st.doc_path,
        "warnings": st.warnings,
    }
    ctx.audit("finding_end", **row)
    print(f"  => {row['outcome_text']}" + (f"  {st.pr_url}" if st.pr_url else ""))
    return row


def write_report(ctx: RunContext, rows: list[dict]) -> str:
    with open(os.path.join(ctx.out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)
    lines = [
        "# AgentSwarmGuard run report",
        "",
        "| Finding | Severity | Outcome | Link | Cost (USD) | Turns |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        link = r["pull_request"] or (r["issues"][-1]["url"] if r["issues"] else "")
        lines.append(
            f"| `{r['finding']}` {r['file']} | {r['severity']} | {r['outcome_text']} | {link} | "
            f"{r['cost_usd'] if r['cost_usd'] is not None else ''} | {r['turns'] or ''} |"
        )
    total = sum(r["cost_usd"] or 0 for r in rows)
    lines += ["", f"Total model cost: ${total:.2f} for {len(rows)} findings. Delivery metrics: dora-report.md. "
              "Audit trail: audit.jsonl"]
    warnings = [w for r in rows for w in (r.get("warnings") or [])]
    if warnings:
        lines += ["", "Warnings:", *[f"- {w}" for w in warnings]]
    path = os.path.join(ctx.out_dir, "report.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return path


async def run_all(ctx: RunContext, findings: list[scanner.Finding]) -> list[dict]:
    rows = []
    run_started = time.time()
    for finding in findings:
        try:
            rows.append(await run_finding(ctx, finding))
        except Exception as e:  # one bad finding must not stop the batch
            ctx.audit("finding_error", finding=finding.id, error=str(e))
            print(f"  !! {finding.id} failed: {e}")
            rows.append({"finding": finding.id, "rule": finding.rule, "severity": finding.severity,
                         "file": f"{finding.file}:{finding.line}", "outcome": "error", "outcome_text": f"Error: {e}",
                         "summary": "", "pull_request": None, "issues": [], "fix_attempts": 0,
                         "validation_runs": 0, "cost_usd": None, "turns": None, "seconds": None,
                         "effort_minutes": finding.effort_minutes, "created_at": finding.created_at})
    run_ended = time.time()
    gitops.git(ctx.repo_dir, "checkout", "--quiet", ctx.base_branch)
    path = write_report(ctx, rows)
    dora_path = dora.write_report(ctx.out_dir, rows, ctx.policy, ctx.repo_label, run_started, run_ended)
    print(f"\nReport: {path}\nDORA report: {dora_path}")
    return rows
