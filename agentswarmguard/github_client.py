"""GitHub REST client (standard library only), plus a local stand-in for offline demos.

The token needs only: Contents (read/write), Pull requests (read/write), Issues (read/write)
on the one demo repository. There is deliberately no merge method anywhere in this file.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request


class GitHubError(RuntimeError):
    pass


class GitHubClient:
    def __init__(self, token: str, repo: str, api: str = "https://api.github.com"):
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
            raise ValueError("repo must look like owner/name")
        self._token = token
        self.repo = repo
        self.last_warning: str | None = None
        self.api = api.rstrip("/")

    @property
    def clone_url(self) -> str:
        return f"https://github.com/{self.repo}.git"

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            f"{self.api}/repos/{self.repo}{path}",
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "agentswarmguard",
                **({"Content-Type": "application/json"} if data else {}),
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                text = resp.read().decode()
                return json.loads(text) if text else {}
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:500]
            raise GitHubError(f"GitHub {method} {path} -> {e.code}: {detail}") from None

    def default_branch(self) -> str:
        return self._request("GET", "")["default_branch"]

    def create_pull(self, head: str, base: str, title: str, body: str, labels: list[str]) -> str:
        pr = self._request("POST", "/pulls", {"head": head, "base": base, "title": title, "body": body})
        self.last_warning = None
        if labels:
            try:  # a missing label must never lose a pull request that was already opened
                self._request("POST", f"/issues/{pr['number']}/labels", {"labels": labels})
            except GitHubError as e:
                self.last_warning = f"PR opened, but labels were not added: {e}"
        return pr["html_url"]

    def create_issue(self, title: str, body: str, labels: list[str]) -> str:
        self.last_warning = None
        try:
            issue = self._request("POST", "/issues", {"title": title, "body": body, "labels": labels})
        except GitHubError as e:
            if not labels or "-> 422" not in str(e):
                raise
            issue = self._request("POST", "/issues", {"title": title, "body": body})
            self.last_warning = f"Issue created without labels ({e})"
        return issue["html_url"]


class LocalOutbox:
    """Same interface as GitHubClient, but writes PRs and issues as Markdown files."""

    def __init__(self, out_dir: str):
        self.out_dir = out_dir
        self.repo = "local"
        self.last_warning: str | None = None
        os.makedirs(os.path.join(out_dir, "pull_requests"), exist_ok=True)
        os.makedirs(os.path.join(out_dir, "issues"), exist_ok=True)

    def default_branch(self) -> str:
        return "main"

    def _write(self, folder: str, name: str, title: str, body: str, labels: list[str]) -> str:
        path = os.path.join(self.out_dir, folder, f"{name}.md")
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# {title}\n\nLabels: {', '.join(labels)}\n\n{body}\n")
        return "file://" + os.path.abspath(path)

    def create_pull(self, head: str, base: str, title: str, body: str, labels: list[str]) -> str:
        return self._write("pull_requests", head.replace("/", "_"), f"{title} ({head} -> {base})", body, labels)

    def create_issue(self, title: str, body: str, labels: list[str]) -> str:
        n = len(os.listdir(os.path.join(self.out_dir, "issues"))) + 1
        return self._write("issues", f"{n:03d}", title, body, labels)
