"""Git operations. The GitHub token is passed per command and never written to .git/config."""

from __future__ import annotations

import base64
import hashlib
import subprocess

AUTHOR = ["-c", "user.name=AgentSwarmGuard", "-c", "user.email=agentswarmguard@users.noreply.github.com"]


class GitError(RuntimeError):
    pass


def _auth_args(token: str | None) -> list[str]:
    if not token:
        return []
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return ["-c", f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}"]


def git(repo: str, *args: str, token: str | None = None, check: bool = True) -> str:
    proc = subprocess.run(
        ["git", *_auth_args(token), *AUTHOR, *args], cwd=repo, capture_output=True, text=True
    )
    if check and proc.returncode != 0:
        detail = (proc.stderr.strip() or proc.stdout.strip())[-500:]
        raise GitError(f"git {args[0]} failed: {detail}")
    return proc.stdout


def clone(url: str, dest: str, token: str | None = None, depth: int | None = None, branch: str | None = None) -> None:
    extra = (["--depth", str(depth)] if depth else []) + (["--branch", branch] if branch else [])
    proc = subprocess.run(
        ["git", *_auth_args(token), "clone", "--quiet", *extra, url, dest], capture_output=True, text=True
    )
    if proc.returncode != 0:
        raise GitError(f"git clone failed: {proc.stderr.strip()[-500:]}")


def init_local(repo: str) -> None:
    """Make a plain folder a git repo with one base commit (local mode)."""
    git(repo, "init", "--quiet", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "--allow-empty", "-m", "Base commit")


def current_branch(repo: str) -> str:
    return git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()


def prepare_branch(repo: str, base: str, branch: str) -> None:
    """Start a clean branch for one finding from the base branch."""
    git(repo, "checkout", "--quiet", base)
    git(repo, "reset", "--quiet", "--hard")
    git(repo, "clean", "--quiet", "-fd")
    git(repo, "checkout", "--quiet", "-B", branch)


def discard_changes(repo: str) -> None:
    git(repo, "reset", "--quiet", "--hard")
    git(repo, "clean", "--quiet", "-fd")


def staged_diff(repo: str) -> str:
    git(repo, "add", "-A")
    return git(repo, "diff", "--cached")


def changed_files(repo: str) -> list[str]:
    git(repo, "add", "-A")
    return [p for p in git(repo, "diff", "--cached", "--name-only").splitlines() if p]


def name_status(repo: str) -> list[tuple[str, str]]:
    """(status, path) for every staged change: A added, M modified, D deleted, R renamed."""
    git(repo, "add", "-A")
    rows = []
    for line in git(repo, "diff", "--cached", "--name-status").splitlines():
        parts = line.split("\t")
        rows.append((parts[0][0], parts[-1]))
    return rows


def code_diff(repo: str, exclude_prefixes: tuple[str, ...] = ()) -> str:
    """The staged diff, leaving out paths under the given prefixes (tests, docs)."""
    git(repo, "add", "-A")
    paths = [p for _, p in name_status(repo) if not p.startswith(exclude_prefixes)]
    return git(repo, "diff", "--cached", "--", *paths) if paths else ""


def undo_last_commit(repo: str) -> None:
    git(repo, "reset", "--quiet", "--soft", "HEAD~1")


def can_push(repo: str, token: str | None, branch: str) -> str | None:
    """Check write access without changing anything. Returns an error message, or None."""
    proc = subprocess.run(
        ["git", *_auth_args(token), "push", "--dry-run", "--quiet", "origin", f"HEAD:refs/heads/{branch}"],
        cwd=repo, capture_output=True, text=True,
    )
    return None if proc.returncode == 0 else proc.stderr.strip()[-400:]


def diff_size(repo: str, exclude_prefixes: tuple[str, ...] = ("tests/",)) -> int:
    git(repo, "add", "-A")
    total = 0
    for row in git(repo, "diff", "--cached", "--numstat").splitlines():
        added, removed, path = row.split("\t", 2)
        if path.startswith(exclude_prefixes) or added == "-":
            continue
        total += int(added) + int(removed)
    return total


def diff_hash(repo: str) -> str:
    return hashlib.sha256(staged_diff(repo).encode()).hexdigest()


def commit_all(repo: str, message: str) -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", message)
    return git(repo, "rev-parse", "HEAD").strip()


def push(repo: str, branch: str, token: str | None, remote: str = "origin") -> None:
    git(repo, "push", "--quiet", "--force-with-lease", remote, f"{branch}:{branch}", token=token)
