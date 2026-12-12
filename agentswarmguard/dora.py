"""Delivery report in DORA terms, plus effort and productivity against the scanner's own estimates.

DORA's five software delivery metrics are defined on production deployments. The agent stops
at a reviewed pull request, so this report measures what happens up to that point, labels each
figure as measured or assumed, and names the CI or deployment data that completes the picture
after merge.
"""

from __future__ import annotations

import json
import os
import statistics
from datetime import datetime, timezone


def _parse_time(text: str | None) -> float | None:
    if not text:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    return None


def _fmt_minutes(m: float | None) -> str:
    if m is None:
        return "n/a"
    if m < 1:
        return f"{m * 60:.0f} s"
    if m < 90:
        return f"{int(m)} min" if float(m).is_integer() else f"{m:.1f} min"
    return f"{m / 60:.1f} h"


def _pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f}%" if b else "n/a"


def compute(rows: list[dict], policy, run_started: float, run_ended: float) -> dict:
    fixed = [r for r in rows if r.get("outcome") == "fixed_pr_opened"]
    attempted = [r for r in rows if (r.get("validation_runs") or 0) > 0]
    issues = sum(len(r.get("issues") or []) for r in rows)
    lead = [((r["pr_opened_at"] - r["started_at"]) / 60) for r in fixed if r.get("pr_opened_at") and r.get("started_at")]
    ages = []
    for r in fixed:
        created = _parse_time(r.get("created_at"))
        if created and r.get("pr_opened_at"):
            ages.append((r["pr_opened_at"] - created) / 86400)
    validation_runs = sum(r.get("validation_runs") or 0 for r in rows)
    failed_runs = sum(r.get("fix_attempts") or 0 for r in rows)
    reworked = [r for r in attempted if (r.get("validation_runs") or 0) > 1]
    behaviour_changes = [r for r in rows if r.get("existing_tests_changed")]

    scanner_effort = sum(r.get("effort_minutes") or 0 for r in rows)
    with_estimate = sum(1 for r in rows if r.get("effort_minutes") is not None)
    overhead = policy.manual_overhead_minutes_per_finding * len(rows)
    manual = scanner_effort + overhead
    review = policy.review_minutes_per_pr * len(fixed) + getattr(policy, "issue_review_minutes", 10) * issues
    agent_minutes = sum((r.get("seconds") or 0) for r in rows) / 60
    cost = sum(r.get("cost_usd") or 0 for r in rows)
    return {
        "run": {
            "started": datetime.fromtimestamp(run_started, timezone.utc).isoformat(timespec="seconds"),
            "minutes": round((run_ended - run_started) / 60, 1),
            "findings": len(rows),
            "pull_requests": len(fixed),
            "issues": issues,
        },
        "dora": {
            "change_lead_time_minutes": {"median": round(statistics.median(lead), 1) if lead else None,
                                         "max": round(max(lead), 1) if lead else None, "scope": "finding picked up -> PR ready"},
            "deployment_frequency": {"prs_ready": len(fixed), "run_minutes": round((run_ended - run_started) / 60, 1),
                                     "scope": "PRs ready for review in this run; deployments are counted by CI after merge"},
            "change_fail_rate": {"failed_validations": failed_runs, "validations": validation_runs,
                                 "rate": round(failed_runs / validation_runs, 3) if validation_runs else None,
                                 "scope": "candidate fixes rejected before merge"},
            "failed_deployment_recovery_time": {"vulnerability_open_days_median": round(statistics.median(ages), 1) if ages else None,
                                                "scope": "security analogue: scanner first report -> fix ready"},
            "deployment_rework_rate": {"reworked": len(reworked), "attempted": len(attempted),
                                       "rate": round(len(reworked) / len(attempted), 3) if attempted else None,
                                       "behaviour_changes": len(behaviour_changes),
                                       "scope": "fixes that needed a correction before passing validation"},
        },
        "effort": {
            "scanner_estimate_minutes": scanner_effort,
            "findings_with_scanner_estimate": with_estimate,
            "manual_overhead_minutes": overhead,
            "manual_total_minutes": manual,
            "human_review_minutes": review,
            "agent_minutes": round(agent_minutes, 1),
            "saved_minutes": manual - review,
            "saved_share": round((manual - review) / manual, 3) if manual else None,
            "model_cost_usd": round(cost, 2),
            "cost_per_pr_usd": round(cost / len(fixed), 2) if fixed else None,
        },
    }


def render(m: dict, rows: list[dict], policy, repo: str) -> str:
    d, e, run = m["dora"], m["effort"], m["run"]
    clt, df, cfr, rec, rw = (d["change_lead_time_minutes"], d["deployment_frequency"], d["change_fail_rate"],
                             d["failed_deployment_recovery_time"], d["deployment_rework_rate"])
    lines = [
        "# Remediation delivery report (DORA view)",
        "",
        f"Repository **{repo}** · run started {run['started']} · {run['minutes']} min · "
        f"{run['findings']} finding(s) · **{run['pull_requests']} PR(s) ready for review** · {run['issues']} issue(s) for people",
        "",
        "## The five DORA metrics, measured up to the pull request",
        "",
        "DORA defines these on production deployments. AgentSwarmGuard stops at a reviewed PR, so each row says what this run",
        "measures and what CI or deployment data adds after merge.",
        "",
        "| DORA metric | This run | What is measured | After merge, add |",
        "|---|---|---|---|",
        f"| Change lead time | median **{_fmt_minutes(clt['median'])}** (max {_fmt_minutes(clt['max'])}) | finding picked up to PR ready | review wait and pipeline time to production |",
        f"| Deployment frequency | **{df['prs_ready']}** PR(s) ready in {df['run_minutes']} min | security fixes ready to ship | production deployments per day from CI/CD |",
        f"| Change fail rate | **{_pct(cfr['failed_validations'], cfr['validations'])}** ({cfr['failed_validations']} of {cfr['validations']} candidate fixes rejected) | failures caught before merge, which never reach production | deployments needing rollback or hotfix |",
        f"| Failed deployment recovery time | vulnerability open **{rec['vulnerability_open_days_median'] if rec['vulnerability_open_days_median'] is not None else 'n/a'} days** at fix (median) | security analogue: first reported to fix ready | time to restore after a failed deployment |",
        f"| Deployment rework rate | **{_pct(rw['reworked'], rw['attempted'])}** ({rw['reworked']} of {rw['attempted']} fixes needed a correction) · {rw['behaviour_changes']} behaviour change(s) flagged | rework before merge | unplanned deployments caused by incidents |",
        "",
        "## Effort and productivity",
        "",
        "| | Manual remediation | With AgentSwarmGuard |",
        "|---|---|---|",
        f"| Fix effort (scanner estimate) | {_fmt_minutes(e['scanner_estimate_minutes'])} for {e['findings_with_scanner_estimate']} finding(s) with an estimate | done by the agent |",
        f"| Triage, tests, PR and docs (assumed {policy.manual_overhead_minutes_per_finding} min per finding) | {_fmt_minutes(e['manual_overhead_minutes'])} | done by the agent |",
        f"| People's time | **{_fmt_minutes(e['manual_total_minutes'])}** | **{_fmt_minutes(e['human_review_minutes'])}** review (assumed {policy.review_minutes_per_pr} min per PR, {getattr(policy, 'issue_review_minutes', 10)} min per issue) |",
        f"| Agent time and cost | - | {_fmt_minutes(e['agent_minutes'])} · ${e['model_cost_usd']:.2f} model cost" + (f" · ${e['cost_per_pr_usd']:.2f} per PR" if e['cost_per_pr_usd'] is not None else "") + " |",
        f"| **People's time saved** | | **{_fmt_minutes(e['saved_minutes'])}** ({_pct(e['saved_minutes'], e['manual_total_minutes'])}) |",
        "",
        "## Per finding",
        "",
        "| Finding | Severity | Outcome | Picked up to PR | Scanner estimate | Attempts | Delta tests | Existing tests changed | Cost |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lt = (r["pr_opened_at"] - r["started_at"]) / 60 if r.get("pr_opened_at") and r.get("started_at") else None
        lines.append(
            f"| `{r['finding']}` {r['file']} | {r['severity']} | {r['outcome_text']} | {_fmt_minutes(lt)} | "
            f"{_fmt_minutes(r.get('effort_minutes')) if r.get('effort_minutes') is not None else 'n/a'} | "
            f"{r.get('validation_runs') or 0} | {len(r.get('delta_tests') or [])} | {len(r.get('existing_tests_changed') or [])} | "
            f"{'$%.2f' % r['cost_usd'] if r.get('cost_usd') is not None else ''} |"
        )
    lines += [
        "",
        "## Assumptions",
        "",
        f"- Manual overhead per finding: {policy.manual_overhead_minutes_per_finding} min (triage, writing tests, PR, documentation). Scanner estimates cover the code change only.",
        f"- Review time: {policy.review_minutes_per_pr} min per PR and {getattr(policy, 'issue_review_minutes', 10)} min per issue. Replace with measured review times when available.",
        "- Change these in policy.yaml. All other figures are measured in this run (see report.json and audit.jsonl).",
        "",
    ]
    return "\n".join(lines)


def write_report(out_dir: str, rows: list[dict], policy, repo: str, run_started: float, run_ended: float) -> str:
    metrics = compute(rows, policy, run_started, run_ended)
    with open(os.path.join(out_dir, "dora-report.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)
    path = os.path.join(out_dir, "dora-report.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(render(metrics, rows, policy, repo))
    return path
