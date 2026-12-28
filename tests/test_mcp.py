"""Talk to the real MCP server over stdio, exactly as the agent does."""
import json

import pytest

from conftest import make_repo, run
from graph_helpers import server_args
from prreview.session import mcp_tools

BASE = {"a.py": "x = 1\n"}
HEAD = {"a.py": "import os\nx = 1\npassword = 'hunter2'\n", "docs/readme.md": "hello\n"}


@pytest.fixture
def repo(tmp_path):
    return make_repo(tmp_path, BASE, HEAD)


def test_tool_surface(repo, tmp_path):
    async def go():
        async with mcp_tools(server_args(repo, tmp_path)) as tools:
            return set(tools)
    assert run(go()) == {"list_changed_files", "get_diff", "read_file", "search_code", "run_linter", "publish_review"}


def test_tools_work_end_to_end(repo, tmp_path):
    async def go():
        async with mcp_tools(server_args(repo, tmp_path)) as tools:
            out = {}
            out["files"] = await tools["list_changed_files"].ainvoke({})
            out["diff"] = await tools["get_diff"].ainvoke({"path": "a.py"})
            out["read"] = await tools["read_file"].ainvoke({"path": "a.py"})
            out["search"] = await tools["search_code"].ainvoke({"pattern": "hunter2"})
            out["lint"] = await tools["run_linter"].ainvoke({"path": "a.py"})
            return out
    from prreview.graph import as_text
    out = {k: as_text(v) for k, v in run(go()).items()}
    assert {f["path"] for f in json.loads(out["files"])} == {"a.py", "docs/readme.md"}
    assert "+password = 'hunter2'" in out["diff"]
    assert "    3  password = 'hunter2'" in out["read"]
    assert "a.py:3:password" in out["search"]
    assert "F401" in out["lint"]


@pytest.mark.parametrize("tool,args", [
    ("read_file", {"path": "../../../etc/passwd"}),
    ("read_file", {"path": "/etc/passwd"}),
    ("get_diff", {"path": "..\\..\\windows\\win.ini"}),
    ("run_linter", {"path": "../x.py"}),
    ("search_code", {"pattern": "x", "path_glob": "../../*"}),
])
def test_hostile_arguments_return_errors_not_data(repo, tmp_path, tool, args):
    async def go():
        async with mcp_tools(server_args(repo, tmp_path)) as tools:
            return await tools[tool].ainvoke(args)
    from prreview.graph import as_text
    assert as_text(run(go())).startswith("ERROR")


def test_server_survives_bad_calls_and_keeps_working(repo, tmp_path):
    async def go():
        async with mcp_tools(server_args(repo, tmp_path)) as tools:
            for _ in range(5):
                await tools["read_file"].ainvoke({"path": "../nope"})
            return await tools["get_diff"].ainvoke({"path": "a.py"})
    from prreview.graph import as_text
    assert "hunter2" in as_text(run(go()))


def test_publish_validates_its_input(repo, tmp_path):
    from prreview.graph import as_text

    async def go(comments_json):
        async with mcp_tools(server_args(repo, tmp_path)) as tools:
            return as_text(await tools["publish_review"].ainvoke({"summary": "s", "comments_json": comments_json}))
    assert go and run(go("not json")).startswith("ERROR")
    assert run(go('{"a": 1}')).startswith("ERROR")
    assert run(go('[{"path": "a.py"}]')).startswith("ERROR")
    ok = json.loads(run(go('[{"path": "a.py", "line": 1, "body": "hi"}]')))
    assert ok["comments"] == 1 and (tmp_path / "out").exists()
