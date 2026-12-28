"""Settings, read from environment variables so nothing sensitive is hard-coded."""
import os
from dataclasses import dataclass, field


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    model: str = field(default_factory=lambda: os.environ.get("PRREVIEW_MODEL", "qwen3.5:4b"))
    ollama_url: str = field(default_factory=lambda: os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434"))
    num_ctx: int = field(default_factory=lambda: _int("PRREVIEW_NUM_CTX", 8192))
    max_files: int = field(default_factory=lambda: _int("PRREVIEW_MAX_FILES", 25))
    max_tool_rounds: int = field(default_factory=lambda: _int("PRREVIEW_MAX_TOOL_ROUNDS", 3))
    max_findings_per_file: int = field(default_factory=lambda: _int("PRREVIEW_MAX_FINDINGS_PER_FILE", 6))
    file_timeout_s: int = field(default_factory=lambda: _int("PRREVIEW_FILE_TIMEOUT", 240))
    max_concurrency: int = field(default_factory=lambda: _int("PRREVIEW_CONCURRENCY", 2))


# Files that are noise for a reviewer: reviewing them wastes tokens and invites false positives.
IGNORED_SUFFIXES = (
    ".lock", ".min.js", ".min.css", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico",
    ".pdf", ".zip", ".gz", ".woff", ".woff2", ".ttf", ".pyc", ".snap",
)
IGNORED_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "Cargo.lock", "go.sum", "composer.lock",
}
IGNORED_DIRS = ("node_modules/", "vendor/", "dist/", "build/", ".venv/", "__pycache__/")


def is_reviewable(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if name in IGNORED_NAMES or path.lower().endswith(IGNORED_SUFFIXES):
        return False
    return not any(path.startswith(d) or f"/{d}" in path for d in IGNORED_DIRS)
