"""Command line entry point.

  python -m agentswarmguard scan  PATH [-o findings.json]
  python -m agentswarmguard run   --repo OWNER/NAME [--findings F] [--only ID] [--max-fix-attempts N]
  python -m agentswarmguard run   --local ../sec-agent/demo-target         (offline: PRs and issues become files)
  python -m agentswarmguard run   --repo OWNER/WebGoat --findings sonar-issues.json   (Java + SonarQube)
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
import shutil
import subprocess
import sys
import time

from . import gitops, scanner
from .config import Policy
from .github_client import GitHubClient, GitHubError, LocalOutbox
from .orchestrator import run_all
from .state import RunContext

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _scan(args) -> int:
    findings = scanner.scan_repo(args.path)
    for f in findings:
        print(f"{f.id:22} {f.severity:8} {f.file}:{f.line}  {f.message}")
    if args.output:
        scanner.write_findings(findings, args.output)
        print(f"Wrote {len(findings)} findings to {args.output}")
    return 0


def _java_check(repo: str) -> str | None:
    """Warn early if the local JDK is older than the project needs."""
    pom = os.path.join(repo, "pom.xml")
    if not os.path.exists(pom):
        return None
    m = re.search(r"<java.version>(\d+)</java.version>", open(pom, encoding="utf-8").read())
    need = int(m.group(1)) if m else None
    try:
        out = subprocess.run(["java", "-version"], capture_output=True, text=True).stderr
    except FileNotFoundError:
        return "Java is not installed; Maven validation will fail. Install a JDK" + (f" {need}+" if need else "") + "."
    have = re.search(r'version "(\d+)', out)
    if need and have and int(have.group(1)) < need:
        return f"This project needs JDK {need}, but java -version reports {have.group(1)}. Set JAVA_HOME to a JDK {need}."
    return None


def _run(args) -> int:
    policy = Policy.load(args.policy)
    if args.max_fix_attempts:
        policy.attempts_override = args.max_fix_attempts
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out_dir = os.path.abspath(os.path.join(args.out, stamp))
    work = os.path.join(out_dir, "repo")
    os.makedirs(out_dir, exist_ok=True)
    findings_path = os.path.abspath(args.findings) if args.findings else None

    if args.local:
        shutil.copytree(args.local, work, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
        gitops.init_local(work)
        outbox, token, base = LocalOutbox(out_dir), None, "main"
    else:
        token = os.environ.pop("GITHUB_TOKEN", None)  # removed from the environment the agent can see
        if not token:
            print("Set GITHUB_TOKEN (fine-grained: contents, pull requests and issues read/write on this repo).")
            return 2
        outbox = GitHubClient(token, args.repo)
        base = args.base or outbox.default_branch()
        print(f"Cloning {args.repo} ({base})...")
        gitops.clone(outbox.clone_url, work, token, depth=policy.clone_depth, branch=base)
        problem = gitops.can_push(work, token, f"{policy.branch_prefix}preflight")
        if problem:
            print("Stopped before any agent work: the token cannot push to this repository.\n"
                  "Give the fine-grained token Contents: Read and write (plus Pull requests and Issues) on "
                  f"{args.repo}.\nGit said: {problem}")
            return 2

    if findings_path:
        findings = scanner.load_findings(findings_path, types=args.types)
    elif os.path.exists(os.path.join(work, "findings.json")):
        findings = scanner.load_findings(os.path.join(work, "findings.json"))
    else:
        findings = scanner.scan_repo(work)
    if args.only:
        findings = [f for f in findings if f.id in args.only or f.external_key in args.only]
    missing = [f for f in findings if not os.path.exists(os.path.join(work, f.file))]
    for f in missing:
        print(f"Skipping {f.id}: {f.file} is not in the repository (is the scanner export for another branch?)")
    findings = [f for f in findings if f not in missing]
    if not findings:
        print("No findings to work on.")
        return 0
    if any(f.language == "java" for f in findings):
        warning = _java_check(work)
        if warning:
            print(f"Warning: {warning}")

    label = args.repo or args.local
    print(f"AgentSwarmGuard: {len(findings)} finding(s) in {label}, base branch {base}. Output: {out_dir}")
    ctx = RunContext(repo_dir=work, out_dir=out_dir, policy=policy, outbox=outbox, base_branch=base,
                     token=token, model=args.model or os.environ.get("AGENTSWARMGUARD_MODEL"), repo_label=label)
    asyncio.run(run_all(ctx, findings))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentswarmguard", description="Agentic vulnerability triage and remediation.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Run the demo scanner on a folder.")
    p_scan.add_argument("path")
    p_scan.add_argument("-o", "--output")
    p_scan.set_defaults(func=_scan)

    p_run = sub.add_parser("run", help="Triage and fix findings, opening PRs and issues.")
    where = p_run.add_mutually_exclusive_group(required=True)
    where.add_argument("--repo", help="GitHub repository, owner/name")
    where.add_argument("--local", help="Local folder (offline mode)")
    p_run.add_argument("--base", help="Base branch (default: the repo's default branch)")
    p_run.add_argument("--findings", help="Scanner output: a SonarQube issues export or this tool's JSON "
                       "(default: findings.json in the repo, else the demo scanner)")
    p_run.add_argument("--types", nargs="*", help="SonarQube issue types to include, e.g. VULNERABILITY BUG (default: all)")
    p_run.add_argument("--only", nargs="*", help="Only these finding ids or SonarQube issue keys")
    p_run.add_argument("--policy", default=os.path.join(HERE, "policy.yaml"))
    p_run.add_argument("--max-fix-attempts", type=int)
    p_run.add_argument("--model", help="Model for all agents (default: AGENTSWARMGUARD_MODEL or the SDK default)")
    p_run.add_argument("--out", default="runs")
    p_run.set_defaults(func=_run)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (GitHubError, gitops.GitError) as e:
        print(f"Stopped: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
