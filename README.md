# AgentSwarmGuard: Agentic Vulnerability Remediation Solution for Agent Swarms on the Claude Agent SDK

AgentSwarmGuard takes scanner findings for a GitHub repository and works each one like a careful
AppSec engineer. It decides whether the finding is real and fixes it with an AST rewrite.
It proves the fix with tests and a rescan, then opens a pull request. When a fix needs a
person, it raises an issue with an impact analysis instead. It never merges.

```
 findings.json ──► coordinator (main agent) ─┬─► triage subagent    read-only: verdict + evidence
 (any scanner)        │                      ├─► fixer subagent     AST fix + delta unit test
                      │                      └─► validator subagent tests, rescan, size, paths
                      ▼
          sec tools (in-process MCP)  ──► git branch / commit / push ──► GitHub PR or issue
          hooks (guardrails + audit)  ──► audit.jsonl, report.md
```

A deterministic Python loop runs one agent session per finding, so each finding gets its own
branch, budget, audit trail and outcome. The agentic parts are inside that loop.

## Set up

Requires Python 3.10+ and git.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...           # or run `claude login` once
python -m pytest -q tests                      # 31 offline tests, no API calls
```

## Run it offline first (no GitHub)

The ABC Pharma patient portal demo lives in its own project, `../sec-agent/demo-target` (GitHub:
`abc-pharma-portal`). A copy is kept in `tests/fixtures/pharma-portal` for the offline tests.

```bash
python -m agentswarmguard run --local ../sec-agent/demo-target
```

This copies the demo repo into `runs/<timestamp>/repo` (its `.git` folder is left out). Pull requests and issues are written as
Markdown files under `runs/<timestamp>/pull_requests` and `runs/<timestamp>/issues`. Use this
as the backup if the network fails during the interview.

## Run it against GitHub

1. Create the demo repository from the pharma portal project (already done for
   `iPAASJedi/abc-pharma-portal`):

   ```bash
   cd ../sec-agent/demo-target && git init -b main && git add -A && git commit -m "Demo service"
   gh repo create YOU/abc-pharma-portal --private --source . --push
   for l in agentswarmguard security confirm-false-positive needs-human-fix behavior-change; do gh label create $l -R YOU/abc-pharma-portal; done
   ```

   Optionally add branch protection on `main` that requires a review. That makes the point
   that a person merges, not the agent.

2. Create a **fine-grained personal access token** for that one repository only, with
   *Contents*, *Pull requests* and *Issues* set to read and write. Nothing else.

3. Run:

   ```bash
   export GITHUB_TOKEN=github_pat_...
   python -m agentswarmguard run --repo YOU/abc-pharma-portal-demo
   python -m agentswarmguard run --repo YOU/abc-pharma-portal-demo --only PY-SQLI-c873d1   # one scene
   ```

The token is read once and removed from the environment, so the agent's shell cannot see it.
Git receives it per command and never writes it into `.git/config`.

## The four demo scenes

| Finding | Expected outcome | What enforces it |
|---|---|---|
| SQL injection, `patient_portal/db.py` | AST fix → delta test → validation passes → **PR opened** | `open_pull_request` refuses anything that has not passed validation, or changed after it |
| XSS, `patient_portal/views.py` | **False positive**: values are escaped. A *confirm-false-positive* issue is raised | `record_outcome` refuses to close a high-severity finding without a person |
| Hardcoded credential, `lims/client.py` | **Handed to a person** with an impact analysis. No code changed | `lims/**` is protected: the hook refuses edits, and `apply_ast_fix` refuses too |
| `yaml.load`, `patient_portal/config_loader.py` | AST fix breaks `!include` → tests fail → **rejected**, change discarded, issue raised | `run_validation` discards the change once attempts run out |

Each run writes `report.md` (outcome, link, cost and turns per finding), `dora-report.md`
(delivery metrics and productivity) and `audit.jsonl` (every tool call, refusal and decision,
with which agent made it).

## Java and SonarQube: fixing WebGoat

AgentSwarmGuard also takes **SonarQube issue exports** and fixes **Java** code. The WebGoat run:

```bash
pip install -r requirements.txt          # adds tree-sitter for the Java AST
java -version                            # WebGoat needs JDK 25; on a Mac:
export JAVA_HOME=$(/usr/libexec/java_home -v 25)

export ANTHROPIC_API_KEY=sk-ant-...
export GITHUB_TOKEN=github_pat_...       # the fine-grained token must include iPAASJedi/WebGoat
python -m agentswarmguard run --repo iPAASJedi/WebGoat \
  --findings ../sonarqube-webgoat/sonarqube-webgoat-short.json
```

What happens for each SonarQube issue:

1. **Import.** `sonar.py` reads the export (`/api/issues/search` format). It picks up the rule,
   severity, CWE, file and line, the scanner's effort estimate, the creation date and the
   **taint flow** from source to sink, which triage verifies.
2. **Triage.** Is the issue real and reachable? Comments such as "intentionally vulnerable"
   don't count: policy says deployed code is production code.
3. **AST fix.** `java_ast.py` parses the file with tree-sitter and finds the exact sink node
   SonarQube reported. For `S5146` (open redirect) it wraps only the user-controlled value in
   `safeRedirectTarget(...)`, which allows same-site relative paths only. It also adds that
   helper and its imports, and corrects any stale "vulnerable" comment. Nothing else in the
   file changes.
4. **JUnit delta test.** A new test class, for example `OpenRedirectRealRedirectS5146Test`,
   covers only the changed behaviour. Four attack inputs fall back to `redirect:/`, and one
   same-site path is kept. The test isn't written for the whole class.
5. **Existing tests.** The fixer searches for tests that assert the old, vulnerable behaviour.
   It updates only those assertions and must explain each change. The PR gets a
   `behavior-change` label. In WebGoat, `OpenRedirectLessonMetadataTest` asserted the redirect
   to `https://attacker.example`.
6. **Documentation.** `docs/security-fixes/<id>.md` is committed with the fix and becomes the
   PR body. It covers what was wrong, the taint flow, what changed and why, the code diff, the
   tests, existing test changes, residual risk and a reviewer checklist.
7. **Validation.** Spotless formats only the changed files. Maven then runs the delta test plus
   the existing tests in the same package (`-Dtest=<package>/*Test.java`), not the whole suite.
   A local rescan confirms the sink is gone, and the change-size and protected-path limits are
   checked. Java gets two attempts, so the fixer can correct one failure.
8. **PR.** Code, delta test and documentation go into one commit, the branch is pushed and the
   PR is opened with the validation evidence. A person merges it.

Every run also writes **`dora-report.md`**. It covers the five DORA metrics as they can be
measured up to the PR (change lead time, deployment frequency, change fail rate, recovery time
as vulnerability open time, rework rate), with what CI adds after merge. It also compares
people's time with and without the agent, starting from SonarQube's own effort estimates.
Assumptions are set in `policy.yaml`.

AST patterns today: Python `PY-SQLI` and `PY-YAML`, and Java `S5146`. Any other Sonar rule
goes to the fixer as a manual edit, labelled for extra review. To add a pattern, add a
function to `java_ast.py` and register it in `JAVA_PATTERNS`.

## Guardrails, all enforced in code

| Guardrail | Where |
|---|---|
| Only the fixer edits code, only the validator validates, only the coordinator opens PRs, raises issues and records outcomes | `hooks.py` (role check on each tool call, using the SDK's subagent attribution) |
| Only the triage, fixer and validator subagents can be started | `hooks.py` |
| No edits outside the repo, to `.git`, or to protected paths | `hooks.py` + `policy.yaml` |
| Shell commands: allowlist only, no chaining or redirection | `hooks.py` + `policy.yaml` |
| PR only for the exact change that passed tests + rescan + size limit | `tools.py` (`run_validation`, `open_pull_request`) |
| Every fix needs a delta test and documentation; changed existing tests must be explained and get a `behavior-change` label | `tools.py` |
| The token can push, checked before any agent work starts | `__main__.py` (`git push --dry-run`) |
| No merge capability anywhere | `github_client.py` has no merge call; `git push` is blocked in the shell |
| Budget and turn limits per finding | `policy.yaml` → `ClaudeAgentOptions` |
| The machine's own Claude settings are ignored | `setting_sources=[]` |

## Live "what if" changes for the interview

* **"Let it try a smarter fix."** `--max-fix-attempts 2`. After safe_load fails, the agent can
  instead make `IncludeLoader` subclass `yaml.SafeLoader`. Its manual fix is reviewed and
  validated like any other.
* **"Our database driver is Postgres."** Set `sql_placeholder: "%s"` in `policy.yaml`.
* **"Payments code is now a validated system too."** Add `"payments/**"` to `protected_paths`.
* **"No patient data in logs."** Add a rule to `scanner.py` and a codemod to `codemods.py`
  (each is about 20 lines), or let the fixer handle it manually with the extra-review label.
* **"Use our scanner."** Pass `--findings their_output.json`. Map its fields to
  `id, rule, severity, cwe, file, line, message`.
* **"Run it nightly."** Call `python -m agentswarmguard run --repo ...` from a scheduled CI job.

## Layout

```
agentswarmguard/
  __main__.py       CLI: scan, run
  orchestrator.py   per-finding loop, ClaudeAgentOptions, report
  prompts.py        coordinator prompt and the three subagent definitions
  tools.py          in-process MCP tools (get_finding, scan_file, apply_ast_fix, write_fix_documentation,
                    run_validation, open_pull_request, create_issue, record_outcome)
  hooks.py          guardrail and audit hooks
  codemods.py       LibCST AST rewrites (Python) and the per-language dispatch
  java_ast.py       tree-sitter AST rewrites for Java (S5146) and their delta tests
  sonar.py          SonarQube / SonarCloud issue import
  fixdoc.py         fix documentation (committed, and used as the PR body)
  dora.py           DORA and productivity report
  scanner.py        demo SAST scanner and the finding format
  gitops.py         git with per-command token
  github_client.py  GitHub REST (no merge) and an offline stand-in
policy.yaml         every rule above, in one place
examples/           sample output (WebGoat S5146 PR, diff, DORA report)
tests/              offline tests; fixtures hold the SonarQube export and a copy of the pharma portal
```

## If something goes wrong

| Message | Fix |
|---|---|
| "the token cannot push to this repository" | Give the fine-grained token *Contents: Read and write* on that repo |
| "the pull request could not be opened" | Add *Pull requests: Read and write* |
| "The issue could not be created" | Add *Issues: Read and write* and check that Issues are enabled on the repo |
| "This project needs JDK 25" | `export JAVA_HOME=$(/usr/libexec/java_home -v 25)` |
| Tests time out on the first Java run | Maven is downloading dependencies; run `./mvnw -q test-compile` once in a clone, or raise `test_timeout_seconds` |

## Notes

* The default model is the SDK's default. Set `--model` or `AGENTSWARMGUARD_MODEL` to pick a model
  per run. A smaller model lowers cost per finding. The cost of each run is in `report.md`.
* The demo scanner is intentionally naive. In a client setting, use the client's scanner and
  keep this one only for the rescan step, or call the client's scanner from `run_validation`.
