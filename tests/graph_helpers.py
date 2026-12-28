"""Shared helpers for tests that run the whole workflow."""
from pathlib import Path

from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

from prreview.config import Settings
from prreview.graph import build_graph, submit_decision, waiting_for_approval
from prreview.session import mcp_tools


def server_args(repo: Path, tmp_path: Path, base="main", head="feature") -> list[str]:
    return ["--repo", str(repo), "--base", base, "--head", head, "--out", str(tmp_path / "out")]


async def run_graph(repo, tmp_path, llm, decide=None, thread="t1", settings=None, db=None):
    """Run the workflow. `decide(request) -> decision`, or None to stop at the approval gate."""
    db = db or str(tmp_path / "ckpt.sqlite")
    async with mcp_tools(server_args(repo, tmp_path)) as tools, AsyncSqliteSaver.from_conn_string(db) as saver:
        graph = build_graph(llm, tools, settings or Settings(max_concurrency=2), saver)
        config = {"configurable": {"thread_id": thread}, "max_concurrency": 2}
        await graph.ainvoke({}, config)
        requests = []
        request = await waiting_for_approval(graph, config)
        if request is not None:
            requests.append(request)
            if decide is not None:
                await submit_decision(graph, config, decide(request))
        return (await graph.aget_state(config)).values, requests


async def resume_graph(repo, tmp_path, llm, decision, thread="t1", db=None):
    db = db or str(tmp_path / "ckpt.sqlite")
    async with mcp_tools(server_args(repo, tmp_path)) as tools, AsyncSqliteSaver.from_conn_string(db) as saver:
        graph = build_graph(llm, tools, Settings(), saver)
        config = {"configurable": {"thread_id": thread}}
        assert await waiting_for_approval(graph, config) is not None
        return await submit_decision(graph, config, decision)
