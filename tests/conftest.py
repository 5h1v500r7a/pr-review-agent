import asyncio
import os
import subprocess
from pathlib import Path
from typing import Any, Callable

import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import ConfigDict, Field

GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}


def git(root: Path, *args: str) -> str:
    p = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=GIT_ENV)
    assert p.returncode == 0, p.stderr
    return p.stdout


def make_repo(tmp_path: Path, base: dict, head: dict, name: str = "repo") -> Path:
    """Create a repo whose `main` has `base` files and whose `feature` branch has `head` files."""
    root = tmp_path / name
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "commit.gpgsign", "false")

    def write(files):
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                p.write_bytes(content)
            else:
                p.write_text(content, encoding="utf-8", newline="\n")

    write(base)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base", "--allow-empty")
    git(root, "checkout", "-q", "-b", "feature")
    write(head)
    for rel in set(base) - set(head):
        (root / rel).unlink()
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "change", "--allow-empty")
    return root


def run(coro):
    return asyncio.run(coro)


class ScriptedLLM(BaseChatModel):
    """A fake chat model: `responder(messages) -> AIMessage`. Records every call."""
    model_config = ConfigDict(arbitrary_types_allowed=True)
    responder: Any = None
    calls: list = Field(default_factory=list)

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.calls.append(list(messages))
        msg = self.responder(messages)
        if isinstance(msg, str):
            msg = AIMessage(content=msg)
        return ChatResult(generations=[ChatGeneration(message=msg)])


def tool_call(name: str, args: dict, id_: str = "call_1") -> AIMessage:
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": id_, "type": "tool_call"}])


def human_text(messages) -> str:
    return "\n".join(str(m.content) for m in messages if m.type == "human")


@pytest.fixture
def sqli_repo(tmp_path):
    base = {"app/db.py": "import sqlite3\n\n\ndef get_user(conn, uid):\n    return None\n"}
    head = {"app/db.py": (
        "import sqlite3\n\n\ndef get_user(conn, uid):\n"
        "    query = \"SELECT * FROM users WHERE id = \" + uid\n"
        "    return conn.execute(query).fetchone()\n")}
    return make_repo(tmp_path, base, head)
