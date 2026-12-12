"""Guardrail hooks. They run inside the agent loop and decide in code, whatever the model wants.

- Roles: only the fixer may edit code, only the validator may validate, and only the
  coordinating agent may open pull requests, raise issues and record outcomes.
- Paths: no edits outside the repository or to protected paths (validated systems, CI).
- Shell: only allowlisted commands, no chaining.
- Audit: every tool call and every refusal is written to audit.jsonl.
"""

from __future__ import annotations

import os
import re

from claude_agent_sdk import HookMatcher

from .state import FindingState, RunContext
from .tools import tool_name

EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
ROLE_OF_TOOL = {
    tool_name("apply_ast_fix"): {"fixer"},
    tool_name("write_fix_documentation"): {"fixer"},
    tool_name("run_validation"): {"validator"},
    tool_name("open_pull_request"): {"main"},
    tool_name("create_issue"): {"main"},
    tool_name("record_outcome"): {"main"},
    **{t: {"fixer"} for t in EDIT_TOOLS},
}
SUBAGENTS = {"triage", "fixer", "validator"}
CHAINING = re.compile(r";|&&|\|\||`|\$\(|>|<\(|\n")


def _role(input_data: dict) -> str:
    if input_data.get("agent_id"):
        return input_data.get("agent_type") or "subagent"
    return "main"


def _deny(reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _allow(reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": reason,
        }
    }


def check_edit_path(ctx: RunContext, path: str) -> str | None:
    """Return a refusal reason, or None if the path may be edited."""
    if not path:
        return "No file path given."
    root = os.path.realpath(ctx.repo_dir)
    full = os.path.realpath(path if os.path.isabs(path) else os.path.join(root, path))
    if os.path.commonpath([root, full]) != root:
        return "Edits outside the repository are not allowed."
    rel = os.path.relpath(full, root).replace(os.sep, "/")
    if rel == ".git" or rel.startswith(".git/"):
        return "Editing git internals is not allowed."
    if ctx.policy.is_protected(rel):
        return (
            f"{rel} is a protected path (validated system or CI). The agent may not change it: "
            "raise a needs_human_fix issue with an impact analysis instead."
        )
    return None


def check_bash(ctx: RunContext, command: str) -> str | None:
    if CHAINING.search(command):
        return "Command chaining, redirection and substitution are not allowed."
    for segment in command.split("|"):
        seg = " ".join(segment.split())
        if not any(seg == p or seg.startswith(p + " ") for p in ctx.policy.bash_allowlist):
            return f"'{seg[:60]}' is not on the shell allowlist. Use the sec tools instead."
    return None


def build_hooks(ctx: RunContext, st: FindingState) -> dict:
    fid = st.finding.id

    async def guard(input_data, tool_use_id, context):
        name = input_data.get("tool_name", "")
        tool_input = input_data.get("tool_input") or {}
        role = _role(input_data)
        reason = None
        allowed_roles = ROLE_OF_TOOL.get(name)
        if ctx.policy.enforce_roles and allowed_roles and role not in allowed_roles:
            reason = f"Role '{role}' may not use {name}; that belongs to: {', '.join(sorted(allowed_roles))}."
        elif name in ("Agent", "Task") and tool_input.get("subagent_type") not in SUBAGENTS:
            reason = f"Only these subagents may be used: {', '.join(sorted(SUBAGENTS))}."
        elif name in EDIT_TOOLS:
            reason = check_edit_path(ctx, tool_input.get("file_path") or tool_input.get("notebook_path", ""))
        elif name == "Bash":
            reason = check_bash(ctx, tool_input.get("command", ""))
            if reason is None:
                ctx.audit("tool_allowed", finding=fid, role=role, tool=name, input=tool_input.get("command"))
                return _allow("On the shell allowlist.")
        if reason:
            ctx.audit("tool_denied", finding=fid, role=role, tool=name, reason=reason)
            return _deny(reason)
        return {}

    async def audit(input_data, tool_use_id, context):
        tool_input = input_data.get("tool_input") or {}
        summary = {k: (str(v)[:200]) for k, v in tool_input.items()}
        ctx.audit("tool_used", finding=fid, role=_role(input_data), tool=input_data.get("tool_name"), input=summary)
        return {}

    return {
        "PreToolUse": [HookMatcher(matcher=None, hooks=[guard])],
        "PostToolUse": [HookMatcher(matcher=None, hooks=[audit])],
    }
