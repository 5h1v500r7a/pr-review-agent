"""GitHub pull request backend (REST API). Same interface as LocalRepo.

The token is read from the environment, sent only to api.github.com, and never logged.
"""
import base64
import os
import re

import httpx

from .repo import RepoError, check_path, clip

API = "https://api.github.com"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
MAX_PAGES = 10


class GitHubPR:
    kind = "github"

    def __init__(self, repo: str, pr: int, token: str | None = None, client: httpx.Client | None = None):
        # "." and ".." match the character class, so check them explicitly: "../x" would walk the API path.
        if not REPO_RE.fullmatch(repo) or any(part in (".", "..") for part in repo.split("/")):
            raise RepoError("repo must look like owner/name")
        self.repo, self.pr = repo, int(pr)
        token = token if token is not None else os.environ.get("GITHUB_TOKEN")
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "prreview"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.has_token = bool(token)
        self.client = client or httpx.Client(base_url=API, headers=headers, timeout=20.0, follow_redirects=False)
        self._meta = None
        self._files = None

    def _get(self, path: str, **params):
        r = self.client.get(path, params=params)
        if r.status_code == 404:
            raise RepoError("not found (or the token cannot see it)")
        if r.status_code in (401, 403):
            raise RepoError(f"GitHub refused the request ({r.status_code}); check the token and rate limit")
        r.raise_for_status()
        return r

    @property
    def meta(self) -> dict:
        if self._meta is None:
            self._meta = self._get(f"/repos/{self.repo}/pulls/{self.pr}").json()
        return self._meta

    def _all_files(self) -> list[dict]:
        if self._files is None:
            files, page = [], 1
            while page <= MAX_PAGES:
                batch = self._get(f"/repos/{self.repo}/pulls/{self.pr}/files", per_page=100, page=page).json()
                files += batch
                if len(batch) < 100:
                    break
                page += 1
            self._files = files
        return self._files

    def changed_files(self) -> list[dict]:
        return [{"path": f["filename"], "status": f.get("status", "modified"),
                 "additions": f.get("additions", 0), "deletions": f.get("deletions", 0),
                 "binary": "patch" not in f} for f in self._all_files()]

    def file_diff(self, path: str) -> str:
        path = check_path(path)
        for f in self._all_files():
            if f["filename"] == path:
                return f.get("patch", "")
        raise RepoError("file is not part of this pull request")

    def read_file(self, path: str, start: int = 1, end: int = 400) -> str:
        path = check_path(path)
        sha = self.meta["head"]["sha"]
        r = self._get(f"/repos/{self.repo}/contents/{path}", ref=sha)
        data = r.json()
        if not isinstance(data, dict) or data.get("type") != "file" or "content" not in data:
            raise RepoError("not a regular file")
        text = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
        lines = text.splitlines()
        start = max(1, int(start))
        end = min(max(start, int(end)), start + 399)
        body = "\n".join(f"{i:>5}  {l}" for i, l in enumerate(lines[start - 1:end], start))
        return clip(body + f"\n[showing lines {start}-{min(end, len(lines))} of {len(lines)}]")

    def search(self, pattern: str, glob: str = "") -> str:
        # The REST API has no cheap code search at a specific commit, so search the changed files only.
        try:
            rx = re.compile(pattern)
        except re.error:
            raise RepoError("invalid regular expression")
        hits = []
        for f in self._all_files()[:20]:
            for n, line in enumerate(f.get("patch", "").splitlines(), 1):
                if line.startswith("+") and rx.search(line):
                    hits.append(f"{f['filename']}: {line[1:][:200]}")
        return clip("\n".join(hits[:50]) or "no matches in changed lines")

    def lint(self, path: str) -> str:
        return "linting is only available for local repositories"

    def publish(self, summary: str, comments: list[dict]) -> dict:
        if not self.has_token:
            raise RepoError("GITHUB_TOKEN is required to post a review")
        payload = {"commit_id": self.meta["head"]["sha"], "body": summary, "event": "COMMENT",
                   "comments": [{"path": c["path"], "line": c["line"], "side": "RIGHT", "body": c["body"]}
                                for c in comments]}
        r = self.client.post(f"/repos/{self.repo}/pulls/{self.pr}/reviews", json=payload)
        if r.status_code >= 400:
            raise RepoError(f"GitHub rejected the review ({r.status_code})")
        return {"posted_to": r.json().get("html_url", f"{self.repo}#{self.pr}"), "comments": len(comments)}
