# Remediation delivery report (DORA view)

Repository **iPAASJedi/WebGoat** · run started 2026-12-12T00:30:03+00:00 · 0.0 min · 1 finding(s) · **1 PR(s) ready for review** · 0 issue(s) for people

## The five DORA metrics, measured up to the pull request

DORA defines these on production deployments. AgentSwarmGuard stops at a reviewed PR, so each row says what this run
measures and what CI or deployment data adds after merge.

| DORA metric | This run | What is measured | After merge, add |
|---|---|---|---|
| Change lead time | median **0 s** (max 0 s) | finding picked up to PR ready | review wait and pipeline time to production |
| Deployment frequency | **1** PR(s) ready in 0.0 min | security fixes ready to ship | production deployments per day from CI/CD |
| Change fail rate | **0%** (0 of 1 candidate fixes rejected) | failures caught before merge, which never reach production | deployments needing rollback or hotfix |
| Failed deployment recovery time | vulnerability open **431.4 days** at fix (median) | security analogue: first reported to fix ready | time to restore after a failed deployment |
| Deployment rework rate | **0%** (0 of 1 fixes needed a correction) · 1 behaviour change(s) flagged | rework before merge | unplanned deployments caused by incidents |

## Effort and productivity

| | Manual remediation | With AgentSwarmGuard |
|---|---|---|
| Fix effort (scanner estimate) | 30.0 min for 1 finding(s) with an estimate | done by the agent |
| Triage, tests, PR and docs (assumed 45 min per finding) | 45.0 min | done by the agent |
| People's time | **75.0 min** | **15.0 min** review (assumed 15 min per PR, 10 min per issue) |
| Agent time and cost | - | 0 s · $0.00 model cost · $0.00 per PR |
| **People's time saved** | | **60.0 min** (80%) |

## Per finding

| Finding | Severity | Outcome | Picked up to PR | Scanner estimate | Attempts | Delta tests | Existing tests changed | Cost |
|---|---|---|---|---|---|---|---|---|
| `S5146-AZacUIWf` src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21 | critical | Fixed: pull request ready for review | 1 s | 30.0 min | 1 | 1 | 1 |  |

## Assumptions

- Manual overhead per finding: 45 min (triage, writing tests, PR, documentation). Scanner estimates cover the code change only.
- Review time: 15 min per PR and 10 min per issue. Replace with measured review times when available.
- Change these in policy.yaml. All other figures are measured in this run (see report.json and audit.jsonl).
