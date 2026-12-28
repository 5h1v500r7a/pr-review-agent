"""Read-only access to a local git repository.

Everything here is built for an adversarial repository and adversarial model output:
  * refs and paths are validated before they reach git (no option injection, no traversal);
  * git is run with an argv list, never a shell, with a timeout;
  * file contents come from git's object database (`git show ref:path`), never from the working
    tree, so symlinks and files outside the repo cannot be read;
  * repo-configured external diff drivers and textconv filters are disabled, because those can
    execute arbitrary commands defined in an untrusted .git/config;
  * untrusted code is never executed or even written to disk (the linter reads stdin).
"""
import os
import re
import subprocess
import sys
import time
from pathlib import Path

REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^@{}\-]{0,199}$")
GLOB_RE = re.compile(r"^[A-Za-z0-9_./*?\-\[\]]{1,200}$")
MAX_FILE_BYTES = 200_000
MAX_OUTPUT_CHARS = 12_000
GIT_TIMEOUT_S = 20


class RepoError(Exception):
    """A user-facing error: safe to show to the model and the user."""


def check_ref(ref: str) -> str:
    if not isinstance(ref, str) or not REF_RE.fullmatch(ref) or ".." in ref or ref.endswith(".lock"):
        raise RepoError(f"invalid git ref: {ref!r}")
    return ref


def check_path(path: str) -> str:
    if not isinstance(path, str) or not path or len(path) > 500 or "\x00" in path:
        raise RepoError("invalid path")
    norm = path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise RepoError("absolute paths are not allowed")
    if any(part in ("", ".", "..") for part in norm.split("/")):
        raise RepoError("path traversal is not allowed")
    return norm


def clip(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    return text if len(text) <= limit else text[:limit] + f"\n[output truncated at {limit} characters]"


class LocalRepo:
    """Backend over a local git checkout, comparing base...head like a pull request does."""

    kind = "local"

    def __init__(self, root: str, base: str, head: str, output_dir: str = "review-output"):
        self.root = Path(root).resolve()
        if not (self.root / ".git").exists():
            raise RepoError(f"not a git repository: {self.root}")
        self.base = check_ref(base)
        self.head = check_ref(head)
        self.output_dir = Path(output_dir).resolve()

    # -- plumbing ---------------------------------------------------------
    def _git(self, *args: str, input_bytes: bytes | None = None) -> bytes:
        cmd = ["git", "-C", str(self.root), "-c", "core.pager=cat", "-c", "core.fsmonitor=false",
               "-c", "protocol.ext.allow=never", *args]
        # Start from our own environment minus any GIT_* overrides, and ignore global/system git
        # config entirely. (Never point HOME at the repo: a committed ~/.gitconfig would then load.)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"})
        # Never inherit our stdin: inside the MCP server it is the protocol pipe, and a child touching it
        # can block (observed on Windows) or read protocol bytes.
        try:
            p = subprocess.run(cmd, input=input_bytes, stdin=None if input_bytes is not None else subprocess.DEVNULL,
                               capture_output=True, timeout=GIT_TIMEOUT_S, env=env)
        except subprocess.TimeoutExpired:
            raise RepoError("git timed out")
        if p.returncode not in (0, 1):  # `git grep` exits 1 for "no match"
            raise RepoError("git error: " + p.stderr.decode(errors="replace").strip()[:300])
        return p.stdout

    # -- backend interface ------------------------------------------------
    def changed_files(self) -> list[dict]:
        rng = f"{self.base}...{self.head}"
        status_out = self._git("diff", "--name-status", "--no-renames", "--no-ext-diff", "-z", rng).decode(errors="replace")
        parts = status_out.split("\0")
        status = {}
        for i in range(0, len(parts) - 1, 2):
            status[parts[i + 1]] = {"A": "added", "M": "modified", "D": "deleted"}.get(parts[i][:1], "modified")
        num_out = self._git("diff", "--numstat", "--no-renames", "--no-ext-diff", "-z", rng).decode(errors="replace")
        files = []
        for rec in filter(None, num_out.split("\0")):
            try:
                add, dele, path = rec.split("\t", 2)
            except ValueError:
                continue
            binary = add == "-"
            files.append({"path": path, "status": status.get(path, "modified"),
                          "additions": 0 if binary else int(add), "deletions": 0 if binary else int(dele),
                          "binary": binary})
        return files

    def file_diff(self, path: str) -> str:
        path = check_path(path)
        out = self._git("diff", "-U3", "--no-renames", "--no-ext-diff", "--no-textconv",
                        f"{self.base}...{self.head}", "--", path)
        return out.decode(errors="replace")

    def read_file(self, path: str, start: int = 1, end: int = 400) -> str:
        path = check_path(path)
        raw = self._git("show", f"{self.head}:{path}")
        if b"\x00" in raw[:8000]:
            return "[binary file]"
        text = raw[:MAX_FILE_BYTES].decode("utf-8", errors="replace")
        lines = text.splitlines()
        start = max(1, int(start))
        end = min(max(start, int(end)), start + 399)
        body = "\n".join(f"{i:>5}  {l}" for i, l in enumerate(lines[start - 1:end], start))
        note = f"\n[showing lines {start}-{min(end, len(lines))} of {len(lines)}]"
        return clip(body + note)

    def search(self, pattern: str, glob: str = "") -> str:
        if not isinstance(pattern, str) or not pattern or len(pattern) > 200 or "\x00" in pattern:
            raise RepoError("invalid search pattern")
        args = ["grep", "-n", "-I", "-E", "--max-count=10", "-e", pattern, self.head, "--"]
        if glob:
            if not GLOB_RE.fullmatch(glob) or ".." in glob:
                raise RepoError("invalid glob")
            args.append(glob)
        out = self._git(*args).decode(errors="replace")
        prefix = self.head + ":"
        lines = [l[len(prefix):][:300] if l.startswith(prefix) else l[:300] for l in out.splitlines()[:50]]
        return clip("\n".join(lines) or "no matches")

    def lint(self, path: str) -> str:
        path = check_path(path)
        if not path.endswith(".py"):
            return "linter only supports .py files"
        raw = self._git("show", f"{self.head}:{path}")[:MAX_FILE_BYTES]
        try:
            p = subprocess.run([sys.executable, "-m", "ruff", "check", "--output-format=concise", "--no-cache",
                                "--isolated", "--select", "E9,F,B,S", "--stdin-filename", path, "-"],
                               input=raw, capture_output=True, timeout=GIT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return "linter timed out"
        out = (p.stdout + p.stderr).decode(errors="replace").strip()
        return clip(out or "no lint problems found")

    def publish(self, summary: str, comments: list[dict]) -> dict:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        name = f"review-{time.strftime('%Y%m%d-%H%M%S')}-{self.head.replace('/', '_')[:40]}.md"
        lines = [f"# Code review ({self.base}...{self.head})", "", summary, ""]
        for c in comments:
            lines += [f"## {c['path']}:{c['line']}", "", c["body"], ""]
        target = self.output_dir / name
        target.write_text("\n".join(lines), encoding="utf-8")
        return {"posted_to": str(target), "comments": len(comments)}
