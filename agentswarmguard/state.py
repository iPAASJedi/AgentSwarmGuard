"""Run-wide context and per-finding state shared by tools, hooks and the orchestrator."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any

from .config import Policy
from .scanner import Finding

OUTCOMES = {
    "fixed_pr_opened": "Fixed: pull request ready for review",
    "false_positive_pending_confirmation": "Dismissed with evidence: waiting for a person to confirm",
    "false_positive_closed": "Dismissed with evidence (low or medium severity)",
    "deferred_to_human": "Handed to a person, no code changed",
    "rejected_failed_validation": "Fix rejected by the validator: nothing shipped",
}


@dataclass
class RunContext:
    repo_dir: str
    out_dir: str
    policy: Policy
    outbox: Any  # GitHubClient or LocalOutbox
    base_branch: str
    token: str | None = None  # None in local mode: nothing is pushed
    model: str | None = None
    repo_label: str = ""

    @property
    def audit_path(self) -> str:
        return os.path.join(self.out_dir, "audit.jsonl")

    def audit(self, event: str, **data: Any) -> None:
        os.makedirs(self.out_dir, exist_ok=True)
        row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, **data}
        with open(self.audit_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, default=str) + "\n")


@dataclass
class FindingState:
    finding: Finding
    branch: str
    baseline_rule_count: int = 0
    attempts: int = 0
    validated_hash: str | None = None
    last_validation: str = ""
    exhausted: bool = False
    pr_url: str | None = None
    issues: list[dict] = field(default_factory=list)
    outcome: str | None = None
    summary: str = ""
    started_at: float = field(default_factory=time.time)
    pr_opened_at: float | None = None
    fix_method: str | None = None  # "ast:<pattern>" or "manual"
    delta_tests: list[str] = field(default_factory=list)
    existing_tests_changed: list[str] = field(default_factory=list)
    doc_path: str | None = None
    doc_fields: dict = field(default_factory=dict)
    validation_runs: int = 0
    warnings: list[str] = field(default_factory=list)

    def issue_kinds(self) -> set[str]:
        return {i["kind"] for i in self.issues}
