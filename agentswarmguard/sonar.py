"""Import issues exported from SonarQube or SonarCloud (the /api/issues/search JSON format)."""

from __future__ import annotations

import os
import re

from .scanner import Finding

LEGACY_SEVERITY = {"BLOCKER": "critical", "CRITICAL": "high", "MAJOR": "medium", "MINOR": "low", "INFO": "low"}
IMPACT_SEVERITY = {"BLOCKER": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "low"}
CLOSED_STATUSES = {"CLOSED", "RESOLVED", "FIXED", "FALSE_POSITIVE", "WONTFIX"}

# CWE for common Sonar security rules (the issues export does not carry it)
RULE_CWE = {
    "S5146": "CWE-601", "S3649": "CWE-89", "S2077": "CWE-89", "S5131": "CWE-79", "S2076": "CWE-78",
    "S2083": "CWE-22", "S6096": "CWE-22", "S5144": "CWE-918", "S2091": "CWE-643", "S5135": "CWE-502",
    "S2068": "CWE-798", "S6437": "CWE-798", "S2245": "CWE-338", "S4790": "CWE-328", "S5145": "CWE-117",
    "S2631": "CWE-1333", "S5334": "CWE-94", "S2078": "CWE-90", "S5147": "CWE-943", "S5167": "CWE-113",
    "S2755": "CWE-611", "S5332": "CWE-319", "S4423": "CWE-327", "S5547": "CWE-327", "S2053": "CWE-759",
}

EXTENSIONS = {".java": "java", ".py": "python", ".kt": "kotlin", ".js": "javascript", ".ts": "typescript",
              ".cs": "csharp", ".go": "go"}


def language_of(path: str) -> str:
    return EXTENSIONS.get(os.path.splitext(path)[1].lower(), "unknown")


def parse_effort(text: str | None) -> int | None:
    """'30min', '1h30min', '2d' (a Sonar day is 8 hours) -> minutes."""
    if not text:
        return None
    total, found = 0, False
    for amount, unit in re.findall(r"(\d+)\s*(d|h|min)", text):
        found = True
        total += int(amount) * {"d": 480, "h": 60, "min": 1}[unit]
    return total if found else None


def _rel(component: str) -> str:
    return component.split(":", 1)[1] if ":" in component else component


def _severity(issue: dict) -> str:
    impacts = issue.get("impacts") or []
    security = [i for i in impacts if i.get("softwareQuality") == "SECURITY"] or impacts
    if security:
        ranked = sorted(security, key=lambda i: list(IMPACT_SEVERITY).index(i.get("severity", "LOW"))
                        if i.get("severity") in IMPACT_SEVERITY else 9)
        return IMPACT_SEVERITY.get(ranked[0].get("severity"), "medium")
    return LEGACY_SEVERITY.get(issue.get("severity", ""), "medium")


def _flow(issue: dict) -> list[dict]:
    flows = issue.get("flows") or []
    if not flows:
        return []
    steps = [
        {"file": _rel(loc.get("component", issue["component"])),
         "line": (loc.get("textRange") or {}).get("startLine"),
         "msg": loc.get("msg", "")}
        for loc in flows[0].get("locations", [])
    ]
    return list(reversed(steps))  # Sonar lists the sink first; show source -> sink


def parse_sonar(data: dict, types: list[str] | None = None) -> list[Finding]:
    wanted = {t.upper() for t in types} if types else None
    findings = []
    for issue in data.get("issues", []):
        statuses = {str(issue.get(k, "")).upper() for k in ("issueStatus", "status")}
        if statuses & CLOSED_STATUSES or issue.get("resolution"):
            continue
        if wanted and issue.get("type", "").upper() not in wanted:
            continue
        rule = issue["rule"]
        number = rule.split(":")[-1]
        rng = issue.get("textRange") or {}
        file = _rel(issue["component"])
        findings.append(
            Finding(
                id=f"{number}-{issue['key'][:8]}",
                rule=rule,
                severity=_severity(issue),
                cwe=RULE_CWE.get(number, "CWE-unknown"),
                file=file,
                line=issue.get("line") or rng.get("startLine") or 1,
                message=issue.get("message", ""),
                language=language_of(file),
                source="sonarqube",
                effort_minutes=parse_effort(issue.get("effort") or issue.get("debt")),
                created_at=issue.get("creationDate"),
                end_line=rng.get("endLine"),
                start_col=rng.get("startOffset"),
                end_col=rng.get("endOffset"),
                external_key=issue["key"],
                flow=_flow(issue),
            )
        )
    return findings
