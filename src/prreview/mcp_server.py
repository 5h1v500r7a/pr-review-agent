"""MCP server exposing review tools over stdio.

Run by the agent as a subprocess:
    python -m prreview.mcp_server --repo PATH --base main --head feature
    python -m prreview.mcp_server --github owner/name --pr 123        (reads GITHUB_TOKEN)

Only read-only tools are meant to be given to the model. `publish_review` is called by the
workflow itself after a human approves; it is never bound to the model.
"""
import argparse
import functools
import json
import sys

from mcp.server.fastmcp import FastMCP

from .github import GitHubPR
from .repo import LocalRepo, RepoError

mcp = FastMCP("prreview-tools")
_backend = None


def backend():
    if _backend is None:
        raise RepoError("server not configured")
    return _backend


def _safe(fn):
    """Turn RepoError into readable text so a bad tool call never crashes the server."""
    @functools.wraps(fn)  # FastMCP builds each tool's schema from the wrapped signature
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except RepoError as e:
            return f"ERROR: {e}"
        except Exception as e:  # noqa: BLE001 - never leak internals/tracebacks to the model
            print(f"internal error in {fn.__name__}: {e!r}", file=sys.stderr)
            return "ERROR: internal error"
    return wrapper


@mcp.tool()
@_safe
def list_changed_files() -> str:
    """List the files changed in the pull request as JSON: path, status, additions, deletions, binary."""
    return json.dumps(backend().changed_files())


@mcp.tool()
@_safe
def get_diff(path: str) -> str:
    """Return the unified diff of one changed file."""
    return backend().file_diff(path)


@mcp.tool()
@_safe
def read_file(path: str, start_line: int = 1, end_line: int = 400) -> str:
    """Read a file as it exists in the pull request head, with line numbers (max 400 lines per call)."""
    return backend().read_file(path, start_line, end_line)


@mcp.tool()
@_safe
def search_code(pattern: str, path_glob: str = "") -> str:
    """Search the repository (extended regex) and return matching lines as path:line:text."""
    return backend().search(pattern, path_glob)


@mcp.tool()
@_safe
def run_linter(path: str) -> str:
    """Run a static linter on a Python file in the pull request head and return its findings."""
    return backend().lint(path)


@mcp.tool()
@_safe
def publish_review(summary: str, comments_json: str) -> str:
    """Publish an approved review. comments_json is a JSON list of {path, line, body}."""
    try:
        comments = json.loads(comments_json)
        assert isinstance(comments, list) and len(comments) <= 100
        clean = [{"path": str(c["path"]), "line": int(c["line"]), "body": str(c["body"])} for c in comments]
    except Exception:  # noqa: BLE001
        return "ERROR: comments_json must be a JSON list of {path, line, body}"
    return json.dumps(backend().publish(summary, clean))


def main(argv=None):
    global _backend
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--base", default="main")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--out", default="review-output")
    ap.add_argument("--github")
    ap.add_argument("--pr", type=int)
    args = ap.parse_args(argv)
    if args.github:
        if not args.pr:
            ap.error("--github needs --pr")
        _backend = GitHubPR(args.github, args.pr)
    elif args.repo:
        _backend = LocalRepo(args.repo, args.base, args.head, args.out)
    else:
        ap.error("give --repo or --github")
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
