"""Policy loading."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch

import yaml


@dataclass
class LanguageProfile:
    name: str
    test_command: str
    format_command: str | None
    test_timeout_seconds: int
    max_fix_attempts: int
    max_diff_lines: int
    test_dirs: list[str]
    extra: dict


@dataclass
class Policy:
    test_command: str = "python -m pytest -q"
    test_timeout_seconds: int = 300
    protected_paths: list[str] = field(default_factory=list)
    human_confirm_dismissal_severities: list[str] = field(default_factory=lambda: ["critical", "high"])
    max_fix_attempts: int = 1
    max_diff_lines: int = 40
    sql_placeholder: str = "?"
    bash_allowlist: list[str] = field(default_factory=list)
    branch_prefix: str = "agentswarmguard/"
    labels: dict[str, list[str]] = field(default_factory=dict)
    max_turns: int = 40
    max_budget_usd_per_finding: float = 2.0
    finding_timeout_minutes: int = 60
    enforce_roles: bool = True
    languages: dict[str, dict] = field(default_factory=dict)
    docs_dir: str = "docs/security-fixes"
    clone_depth: int | None = 1
    review_minutes_per_pr: int = 15
    issue_review_minutes: int = 10
    manual_overhead_minutes_per_finding: int = 45
    triage_guidance: list[str] = field(default_factory=list)
    attempts_override: int | None = None  # set by --max-fix-attempts; wins over every language

    @classmethod
    def load(cls, path: str) -> "Policy":
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def is_protected(self, rel_path: str) -> bool:
        rel = rel_path.replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
        rel = rel.lstrip("/")
        return any(fnmatch(rel, p) or fnmatch("/" + rel, p) for p in self.protected_paths)

    def label(self, kind: str) -> list[str]:
        return list(self.labels.get(kind, ["agentswarmguard"]))

    def language(self, name: str) -> LanguageProfile:
        """Settings for one language: the top-level values, overridden by `languages.<name>`."""
        cfg = dict(self.languages.get(name, {}))
        known = {"test_command", "format_command", "test_timeout_seconds", "max_fix_attempts", "max_diff_lines", "test_dirs"}
        return LanguageProfile(
            name=name,
            test_command=cfg.get("test_command", self.test_command),
            format_command=cfg.get("format_command"),
            test_timeout_seconds=int(cfg.get("test_timeout_seconds", self.test_timeout_seconds)),
            max_fix_attempts=self.attempts_override or int(cfg.get("max_fix_attempts", self.max_fix_attempts)),
            max_diff_lines=int(cfg.get("max_diff_lines", self.max_diff_lines)),
            test_dirs=list(cfg.get("test_dirs", ["tests/"])),
            extra={k: v for k, v in cfg.items() if k not in known},
        )
